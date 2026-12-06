//! LAN client: discovers servers by UDP broadcast and connects to one by network id.
use crate::connection::{ConnectionEvent, SessionPool};
use crate::socket::{MediaConfig, bind_media, recv_discovery};
use bevy_app::prelude::*;
use bevy_ecs::prelude::*;
use nethernet::connection::{Connection, IceMode, Timeouts};
use nethernet::identity::verify_answer;
use nethernet::prelude::{
    LanSignaler, LanSignalerConfig, LanSignalerInput, LanSignalerOutput, Sans, ServerData,
    ServerIdentity, SignalErrorCode, TokenTrust,
};
use nethernet::protocol::constants::{LAN_DISCOVERY_PORT, MAX_DATAGRAM_SIZE};
use nethernet::protocol::{Signal, SignalType};
use nethernet::session::{Channel, Session};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant, SystemTime};

const MAX_DATAGRAMS_PER_TICK: usize = 1024;
const DEFAULT_ATTEMPTS: u32 = 3;

pub struct NetherClientPlugin;

impl Plugin for NetherClientPlugin {
    fn build(&self, app: &mut App) {
        app.add_message::<NetherClientEvent>();
        app.add_systems(
            PreUpdate,
            Self::update
                .in_set(NetherClientSet)
                .run_if(resource_exists::<NetherClient>),
        );
    }
}

impl NetherClientPlugin {
    fn update(mut client: ResMut<NetherClient>, mut events: MessageWriter<NetherClientEvent>) {
        client.update();

        while let Some(event) = client.next_event() {
            events.write(event);
        }
    }
}

/// Set holding the system that polls sockets and emits events.
#[derive(SystemSet, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NetherClientSet;

/// ServerDiscovered carries the server's network id and data; Connected and Disconnected track the one connection.
#[derive(Message, Clone, Debug)]
pub enum NetherClientEvent {
    ServerDiscovered(u64, Box<ServerData>),
    Connected,
    Disconnected,
}

#[derive(Resource)]
pub struct NetherClient {
    signaler: LanSignaler,
    socket: UdpSocket,
    pool: SessionPool<()>,
    session_local_addr: SocketAddr,
    advertised_addrs: Vec<IpAddr>,
    connected: bool,
    connecting_deadline: Option<Instant>,
    answered: bool,
    timeouts: Timeouts,
    attempts: u32,
    attempts_left: u32,
    target: u64,
    ready: bool,
    remote_addr: Option<SocketAddr>,
    rtt: Option<Duration>,
    identity: Option<ServerIdentity>,
    server_trust: Option<TokenTrust>,
    received: VecDeque<Box<[u8]>>,
    received_unreliable: VecDeque<Box<[u8]>>,
    events: VecDeque<NetherClientEvent>,
    buf: Box<[u8]>,
}

impl NetherClient {
    /// Broadcasts discovery to the default port; conf adjusts the LAN signaler config.
    pub fn new<T>(network_id: u64, conf: T) -> std::io::Result<Self>
    where
        T: FnOnce(&mut LanSignalerConfig),
    {
        let mut config = LanSignalerConfig {
            broadcast_address: Some(SocketAddr::new(
                Ipv4Addr::BROADCAST.into(),
                LAN_DISCOVERY_PORT,
            )),
            ..LanSignalerConfig::default()
        };
        conf(&mut config);

        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        socket.set_nonblocking(true)?;
        socket.set_broadcast(true)?;

        let media = bind_media(MediaConfig::default())?;
        let (session_socket, session_local_addr, advertised) =
            (media.socket, media.local_addr, media.advertised);

        Ok(Self {
            signaler: LanSignaler::new(network_id, config),
            socket,
            pool: SessionPool::new(session_socket)?,
            session_local_addr,
            advertised_addrs: advertised,
            connected: false,
            connecting_deadline: None,
            answered: false,
            timeouts: Timeouts::default(),
            attempts: DEFAULT_ATTEMPTS,
            attempts_left: 0,
            target: 0,
            ready: false,
            remote_addr: None,
            rtt: None,
            identity: None,
            server_trust: None,
            received: VecDeque::new(),
            received_unreliable: VecDeque::new(),
            events: VecDeque::new(),
            buf: vec![0u8; MAX_DATAGRAM_SIZE].into_boxed_slice(),
        })
    }

    pub fn discovered(&self) -> &HashMap<u64, ServerData> {
        self.signaler.discovered()
    }

    /// Signs outgoing offers with this identity.
    pub fn set_identity(&mut self, identity: ServerIdentity) {
        self.identity = Some(identity);
    }

    /// How the server's answer is authenticated; `None`, the default, accepts any answer.
    /// When set, an answer without a valid identity ends the attempt with Disconnected.
    pub fn set_server_trust(&mut self, trust: Option<TokenTrust>) {
        self.server_trust = trust;
    }

    pub fn set_timeouts(&mut self, timeouts: Timeouts) {
        self.timeouts = timeouts;
    }

    /// Offers made when negotiation times out; 0 counts as 1.
    pub fn set_attempts(&mut self, attempts: u32) {
        self.attempts = attempts;
    }

    pub fn is_connected(&self) -> bool {
        self.ready
    }

    pub fn rtt(&self) -> Option<Duration> {
        self.rtt
    }

    pub fn remote_addr(&self) -> Option<SocketAddr> {
        self.remote_addr
    }

    /// Starts negotiating; Connected follows once the data channels open.
    pub fn connect(&mut self, target_network_id: u64) -> std::io::Result<()> {
        self.target = target_network_id;
        self.attempts_left = self.attempts.max(1);
        self.begin_attempt()
    }

    fn begin_attempt(&mut self) -> std::io::Result<()> {
        self.attempts_left = self.attempts_left.saturating_sub(1);
        let (mut session, description) = Session::with_advertised(
            self.session_local_addr,
            &self.advertised_addrs,
            true,
            Instant::now(),
        )
        .map_err(std::io::Error::other)?;
        session.set_establish_deadline(self.timeouts.establish());
        let local_ufrag = description.ice.ufrag.clone();

        let connection_id = rand::random::<u64>();
        let (connection, signals) = Connection::connect(
            session,
            description,
            connection_id,
            self.target.to_string(),
            IceMode::Trickle,
        );

        let now = Instant::now();
        for mut signal in signals {
            if let (Some(identity), SignalType::Offer) = (&self.identity, signal.signal_type) {
                signal.data = identity
                    .augment(&signal.data, SystemTime::now())
                    .map_err(std::io::Error::other)?;
            }
            let _ = self.signaler.handle(LanSignalerInput::Signal(signal, now));
        }

        if self.connected {
            self.pool.remove(());
        }
        self.pool.add((), connection, local_ufrag);
        self.connected = true;
        self.connecting_deadline = Some(now + self.timeouts.negotiation);
        self.answered = false;
        self.ready = false;
        self.remote_addr = None;
        self.rtt = None;
        Ok(())
    }

    pub fn disconnect(&mut self) {
        self.connecting_deadline = None;
        if self.connected {
            self.pool.remove(());
            self.connected = false;
        }
        if self.ready {
            self.ready = false;
            self.remote_addr = None;
            self.rtt = None;
            self.events.push_back(NetherClientEvent::Disconnected);
        }
    }

    pub fn send(&mut self, data: &[u8]) -> Result<(), nethernet::error::ProtocolError> {
        self.send_on(Channel::Reliable, data)
    }

    pub fn send_unreliable(&mut self, data: &[u8]) -> Result<(), nethernet::error::ProtocolError> {
        self.send_on(Channel::Unreliable, data)
    }

    fn send_on(
        &mut self,
        channel: Channel,
        data: &[u8],
    ) -> Result<(), nethernet::error::ProtocolError> {
        if !self.connected {
            return Err(nethernet::error::ProtocolError::Other(
                "not connected".to_string(),
            ));
        }
        self.pool.send((), channel, data.into());
        Ok(())
    }

    pub fn recv(&mut self) -> Option<Box<[u8]>> {
        self.received.pop_front()
    }

    pub fn recv_unreliable(&mut self) -> Option<Box<[u8]>> {
        self.received_unreliable.pop_front()
    }

    pub fn next_event(&mut self) -> Option<NetherClientEvent> {
        self.events.pop_front()
    }

    pub fn update(&mut self) {
        let now = Instant::now();

        for (datagram, addr) in recv_discovery(&self.socket, &mut self.buf, MAX_DATAGRAMS_PER_TICK)
        {
            let _ = self
                .signaler
                .handle(LanSignalerInput::Datagram(datagram, addr, now));
        }

        let _ = self.signaler.handle(LanSignalerInput::Update(now));

        while let Some(output) = self.signaler.poll() {
            match output {
                LanSignalerOutput::Datagram(buf, addr) => {
                    let _ = self.socket.send_to(&buf, addr);
                }
                LanSignalerOutput::ServerDiscovered(id, data) => self
                    .events
                    .push_back(NetherClientEvent::ServerDiscovered(id, data)),
                LanSignalerOutput::Signal(signal) => self.handle_signal(signal, now),
                LanSignalerOutput::Wait(_) => {}
            }
        }

        if !self.connected {
            return;
        }

        let mut events = Vec::new();
        self.pool.drive(&mut events);

        for ((), event) in events {
            match event {
                ConnectionEvent::Ready(addr) if !self.ready => {
                    self.ready = true;
                    self.remote_addr = addr;
                    self.connecting_deadline = None;
                    self.events.push_back(NetherClientEvent::Connected);
                }
                ConnectionEvent::Ready(_) => {}
                ConnectionEvent::Rtt(rtt) => self.rtt = Some(rtt),
                ConnectionEvent::Message(Channel::Reliable, data) => self.received.push_back(data),
                ConnectionEvent::Message(Channel::Unreliable, data) => {
                    self.received_unreliable.push_back(data)
                }
                ConnectionEvent::Failed => {
                    self.connecting_deadline = None;
                    self.connected = false;
                    self.events.push_back(NetherClientEvent::Disconnected);
                }
            }
        }

        if let Some(deadline) = self.connecting_deadline
            && now >= deadline
        {
            if !self.answered && self.attempts_left > 0 && self.begin_attempt().is_ok() {
                return;
            }
            self.connecting_deadline = None;
            self.pool.remove(());
            self.connected = false;
            self.events.push_back(NetherClientEvent::Disconnected);
        }
    }

    fn handle_signal(&mut self, signal: Signal, now: Instant) {
        if signal.signal_type == SignalType::Offer || !self.connected {
            return;
        }
        if signal.signal_type == SignalType::Answer
            && let Err(e) =
                verify_answer(&signal.data, self.server_trust.as_ref(), SystemTime::now())
        {
            tracing::debug!("refusing an answer with an invalid identity: {e}");
            if !self.answered && self.connecting_deadline.is_some() {
                let refusal = Signal::error(
                    signal.connection_id,
                    SignalErrorCode::FailedToSetRemoteDescription,
                    self.target.to_string(),
                );
                let _ = self.signaler.handle(LanSignalerInput::Signal(refusal, now));
                self.connecting_deadline = None;
                self.pool.remove(());
                self.connected = false;
                self.events.push_back(NetherClientEvent::Disconnected);
            }
            return;
        }
        if signal.signal_type == SignalType::Answer
            && !self.answered
            && self.connecting_deadline.is_some()
        {
            self.answered = true;
            self.connecting_deadline = Some(now + self.timeouts.establish());
        }
        self.pool.signal((), &signal);
    }
}
