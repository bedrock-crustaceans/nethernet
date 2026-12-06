//! LAN server: UDP discovery and signaling with sessions polled once per frame.
use crate::connection::{ConnectionEvent, SessionPool};
use crate::pending::{PendingLimits, admits_offer};
use crate::socket::{
    MediaConfig, bind_discovery_socket, bind_media, recv_discovery, send_discovery,
};
use bevy_app::prelude::*;
use bevy_ecs::prelude::*;
use nethernet::connection::{IceMode, Timeouts};
use nethernet::error::SignalErrorCode;
use nethernet::prelude::{
    Answered, LanSignaler, LanSignalerConfig, LanSignalerInput, LanSignalerOutput, OfferPolicy,
    PlayerInfo, Sans, ServerData, ServerIdentity, TokenTrust,
};
use nethernet::protocol::constants::MAX_DATAGRAM_SIZE;
use nethernet::protocol::{Signal, SignalType};
use nethernet::session::Channel;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

const MAX_DATAGRAMS_PER_TICK: usize = 1024;

pub struct NetherServerPlugin;

impl Plugin for NetherServerPlugin {
    fn build(&self, app: &mut App) {
        app.add_message::<NetherServerEvent>();
        app.add_systems(
            PreUpdate,
            Self::update
                .in_set(NetherServerSet)
                .run_if(resource_exists::<NetherServer>),
        );
    }
}

impl NetherServerPlugin {
    fn update(mut server: ResMut<NetherServer>, mut events: MessageWriter<NetherServerEvent>) {
        server.update();

        while let Some(event) = server.next_event() {
            events.write(event);
        }
    }
}

/// Set holding the system that polls sockets and emits events.
#[derive(SystemSet, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NetherServerSet;

/// Identifies one session by the peer's network id and the connection id it chose.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NetherSessionId {
    pub network_id: String,
    pub connection_id: u64,
}

/// SessionConnected fires once both data channels are open; SessionDisconnected when the session ends.
#[derive(Message, Clone, Debug)]
pub enum NetherServerEvent {
    SessionConnected(NetherSessionId),
    SessionDisconnected(NetherSessionId),
}

struct SessionEntry {
    ready: bool,
    created: Instant,
    remote_addr: Option<SocketAddr>,
    rtt: Option<Duration>,
    player: Option<Arc<PlayerInfo>>,
    held: Vec<(Channel, Box<[u8]>)>,
}

#[derive(Resource)]
pub struct NetherServer {
    signaler: LanSignaler,
    socket: UdpSocket,
    pool: SessionPool<NetherSessionId>,
    signaler_due: Option<Instant>,
    session_local_addr: SocketAddr,
    advertised_addrs: Vec<IpAddr>,
    identity: Option<ServerIdentity>,
    token_trust: Option<TokenTrust>,
    infer_peer_candidates: bool,
    timeouts: Timeouts,
    pending_limits: PendingLimits,
    sessions: HashMap<NetherSessionId, SessionEntry>,
    received: VecDeque<(NetherSessionId, Box<[u8]>)>,
    received_unreliable: VecDeque<(NetherSessionId, Box<[u8]>)>,
    events: VecDeque<NetherServerEvent>,
    buf: Box<[u8]>,
}

impl NetherServer {
    /// Binds the discovery socket at bind_addr; conf adjusts the LAN signaler config.
    pub fn new<T>(network_id: u64, bind_addr: SocketAddr, conf: T) -> std::io::Result<Self>
    where
        T: FnOnce(&mut LanSignalerConfig),
    {
        Self::new_with(network_id, bind_addr, MediaConfig::default(), conf)
    }

    pub fn new_with<T>(
        network_id: u64,
        bind_addr: SocketAddr,
        media: MediaConfig,
        conf: T,
    ) -> std::io::Result<Self>
    where
        T: FnOnce(&mut LanSignalerConfig),
    {
        let mut config = LanSignalerConfig::default();
        conf(&mut config);

        let socket = bind_discovery_socket(bind_addr)?;

        let media = bind_media(media)?;
        let (session_socket, session_local_addr, advertised) =
            (media.socket, media.local_addr, media.advertised);
        tracing::debug!(
            "NetherNet LAN sessions listen on port {}, advertising {:?}",
            session_local_addr.port(),
            advertised
        );

        Ok(Self {
            signaler: LanSignaler::new(network_id, config),
            socket,
            pool: SessionPool::new(session_socket)?,
            signaler_due: None,
            session_local_addr,
            advertised_addrs: advertised,
            identity: None,
            token_trust: None,
            infer_peer_candidates: true,
            timeouts: Timeouts::default(),
            pending_limits: PendingLimits::default(),
            sessions: HashMap::new(),
            received: VecDeque::new(),
            received_unreliable: VecDeque::new(),
            events: VecDeque::new(),
            buf: vec![0u8; MAX_DATAGRAM_SIZE].into_boxed_slice(),
        })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn media_addr(&self) -> std::io::Result<SocketAddr> {
        self.pool.local_addr()
    }

    pub fn set_identity(&mut self, identity: ServerIdentity) {
        self.identity = Some(identity);
    }

    /// How offers are authenticated; None skips validation.
    pub fn set_token_trust(&mut self, token_trust: Option<TokenTrust>) {
        self.token_trust = token_trust;
    }

    pub fn set_timeouts(&mut self, timeouts: Timeouts) {
        self.timeouts = timeouts;
    }

    /// Adds candidates from the signaling source address when an offer has no routable host candidate.
    pub fn set_infer_peer_candidates(&mut self, infer: bool) {
        self.infer_peer_candidates = infer;
    }

    pub fn set_pending_limits(&mut self, limits: PendingLimits) {
        self.pending_limits = limits;
    }

    /// Replaces the data advertised to discovery requests.
    pub fn set_server_data(&mut self, data: ServerData) {
        let _ = self
            .signaler
            .handle(LanSignalerInput::SetServerData(Box::new(data)));
    }

    pub fn sessions(&self) -> impl Iterator<Item = &NetherSessionId> {
        self.sessions
            .iter()
            .filter(|(_, entry)| entry.ready)
            .map(|(id, _)| id)
    }

    /// Validated identity of the peer, if its offer carried one.
    pub fn player(&self, id: &NetherSessionId) -> Option<Arc<PlayerInfo>> {
        self.sessions.get(id)?.player.clone()
    }

    pub fn rtt(&self, id: &NetherSessionId) -> Option<Duration> {
        self.sessions.get(id)?.rtt
    }

    pub fn remote_addr(&self, id: &NetherSessionId) -> Option<SocketAddr> {
        self.sessions.get(id)?.remote_addr
    }

    pub fn send(
        &mut self,
        id: &NetherSessionId,
        data: &[u8],
    ) -> Result<(), nethernet::error::ProtocolError> {
        self.send_on(id, Channel::Reliable, data)
    }

    pub fn send_unreliable(
        &mut self,
        id: &NetherSessionId,
        data: &[u8],
    ) -> Result<(), nethernet::error::ProtocolError> {
        self.send_on(id, Channel::Unreliable, data)
    }

    fn send_on(
        &mut self,
        id: &NetherSessionId,
        channel: Channel,
        data: &[u8],
    ) -> Result<(), nethernet::error::ProtocolError> {
        if !self.sessions.contains_key(id) {
            return Err(nethernet::error::ProtocolError::Other(
                "unknown session".to_string(),
            ));
        }
        self.pool.send(id.clone(), channel, data.into());
        Ok(())
    }

    pub fn recv(&mut self) -> Option<(NetherSessionId, Box<[u8]>)> {
        self.received.pop_front()
    }

    pub fn recv_unreliable(&mut self) -> Option<(NetherSessionId, Box<[u8]>)> {
        self.received_unreliable.pop_front()
    }

    pub fn disconnect(&mut self, id: &NetherSessionId) {
        if self.sessions.remove(id).is_some() {
            self.pool.remove(id.clone());
            self.events
                .push_back(NetherServerEvent::SessionDisconnected(id.clone()));
        }
    }

    pub fn next_event(&mut self) -> Option<NetherServerEvent> {
        self.events.pop_front()
    }

    pub fn update(&mut self) {
        let now = Instant::now();

        for (datagram, addr) in recv_discovery(&self.socket, &mut self.buf, MAX_DATAGRAMS_PER_TICK)
        {
            let addr = SocketAddr::new(addr.ip().to_canonical(), addr.port());
            let _ = self
                .signaler
                .handle(LanSignalerInput::Datagram(datagram, addr, now));
        }

        let _ = self.signaler.handle(LanSignalerInput::Update(now));

        while let Some(output) = self.signaler.poll() {
            match output {
                LanSignalerOutput::Datagram(buf, addr) => {
                    let _ = send_discovery(&self.socket, &buf, addr);
                }
                LanSignalerOutput::Signal(signal) => self.handle_signal(signal, now),
                LanSignalerOutput::Wait(wait) => self.signaler_due = Some(now + wait),
                LanSignalerOutput::ServerDiscovered(..) => {}
            }
        }

        let mut events = Vec::new();
        self.pool.drive(&mut events);
        self.apply_events(events);

        let expired = expired_unestablished(&mut self.sessions, self.timeouts.establish(), now);
        for id in expired {
            self.pool.remove(id);
        }
    }

    pub fn next_timeout(&self) -> Option<Duration> {
        let now = Instant::now();
        let establish = self.timeouts.establish();
        let deadlines = self
            .sessions
            .values()
            .filter(|entry| !entry.ready)
            .map(|entry| (entry.created + establish).saturating_duration_since(now));
        let signaler = self
            .signaler_due
            .map(|due| due.saturating_duration_since(now));
        deadlines
            .chain(signaler)
            .chain(self.pool.next_timeout())
            .min()
    }

    fn apply_events(&mut self, events: Vec<(NetherSessionId, ConnectionEvent)>) {
        let mut failed = Vec::new();
        for (id, event) in events {
            let Some(entry) = self.sessions.get_mut(&id) else {
                continue;
            };
            match event {
                ConnectionEvent::Ready(addr) if !entry.ready => {
                    entry.ready = true;
                    entry.remote_addr = addr;
                    self.events
                        .push_back(NetherServerEvent::SessionConnected(id.clone()));
                    for (channel, data) in std::mem::take(&mut entry.held) {
                        deliver(
                            &mut self.received,
                            &mut self.received_unreliable,
                            id.clone(),
                            channel,
                            data,
                        );
                    }
                }
                ConnectionEvent::Ready(_) => {}
                ConnectionEvent::Rtt(rtt) => entry.rtt = Some(rtt),
                ConnectionEvent::Message(channel, data) if !entry.ready => {
                    entry.held.push((channel, data))
                }
                ConnectionEvent::Message(channel, data) => deliver(
                    &mut self.received,
                    &mut self.received_unreliable,
                    id,
                    channel,
                    data,
                ),
                ConnectionEvent::Failed => failed.push(id),
            }
        }

        for id in failed {
            self.disconnect(&id);
        }
    }

    fn handle_signal(&mut self, signal: Signal, now: Instant) {
        if signal.signal_type == SignalType::Offer {
            self.handle_offer(signal, now);
            return;
        }

        let id = NetherSessionId {
            network_id: signal.network_id.clone(),
            connection_id: signal.connection_id,
        };
        if self.sessions.contains_key(&id) {
            self.pool.signal(id, &signal);
        }
    }

    fn handle_offer(&mut self, offer: Signal, now: Instant) {
        let id = NetherSessionId {
            network_id: offer.network_id.clone(),
            connection_id: offer.connection_id,
        };
        if self.sessions.contains_key(&id) {
            return;
        }
        let pending = self.sessions.iter().filter(|(_, entry)| !entry.ready);
        let pending = pending.map(|(id, _)| id.network_id.as_str());
        if !admits_offer(pending, &offer.network_id, self.pending_limits) {
            tracing::debug!(
                "Refusing offer from {}: pending offers exceed the limit",
                offer.network_id
            );
            let code = SignalErrorCode::IncomingConnectionIgnored;
            let signal = Signal::error(offer.connection_id, code, offer.network_id);
            let _ = self.signaler.handle(LanSignalerInput::Signal(signal, now));
            return;
        }

        let signaled_from = offer
            .network_id
            .parse()
            .ok()
            .and_then(|network_id| self.signaler.address(network_id));
        let mut policy = OfferPolicy::new(IceMode::Trickle)
            .with_inferred_peer_candidates(self.infer_peer_candidates);
        policy = policy.with_establish_deadline(self.timeouts.establish());
        if let Some(identity) = &self.identity {
            policy = policy.with_identity(identity);
        }
        if let Some(trust) = &self.token_trust {
            policy = policy.with_token_trust(trust);
        }

        let answered = policy
            .admit(&offer, signaled_from, SystemTime::now())
            .and_then(|admitted| {
                admitted.answer_advertising(self.session_local_addr, &self.advertised_addrs, now)
            });
        let Answered {
            connection,
            signals,
            local_ufrag,
            player,
            ..
        } = match answered {
            Ok(answered) => answered,
            Err(e) => {
                tracing::debug!("Refusing offer from {}: {}", offer.network_id, e);
                let signal = Signal::error(offer.connection_id, e.code(), offer.network_id);
                let _ = self.signaler.handle(LanSignalerInput::Signal(signal, now));
                return;
            }
        };

        tracing::debug!(
            "answering {} with candidates {:?}",
            offer.network_id,
            signals
                .iter()
                .flat_map(|signal| signal.data.lines())
                .filter(|line| line.contains("candidate:"))
                .collect::<Vec<_>>()
        );
        for signal in signals {
            let _ = self.signaler.handle(LanSignalerInput::Signal(signal, now));
        }

        self.pool.add(id.clone(), connection, local_ufrag);
        self.sessions.insert(
            id,
            SessionEntry {
                ready: false,
                created: now,
                remote_addr: None,
                rtt: None,
                player: player.map(Arc::new),
                held: Vec::new(),
            },
        );
    }
}

fn expired_unestablished(
    sessions: &mut HashMap<NetherSessionId, SessionEntry>,
    establish: Duration,
    now: Instant,
) -> Vec<NetherSessionId> {
    let mut expired = Vec::new();
    sessions.retain(|id, entry| {
        let keep = entry.ready || now.saturating_duration_since(entry.created) < establish;
        if !keep {
            expired.push(id.clone());
        }
        keep
    });
    expired
}

pub(crate) fn deliver(
    reliable: &mut VecDeque<(NetherSessionId, Box<[u8]>)>,
    unreliable: &mut VecDeque<(NetherSessionId, Box<[u8]>)>,
    id: NetherSessionId,
    channel: Channel,
    data: Box<[u8]>,
) {
    match channel {
        Channel::Reliable => reliable.push_back((id, data)),
        Channel::Unreliable => unreliable.push_back((id, data)),
    }
}

#[cfg(test)]
mod expiry_tests {
    use super::*;

    fn entry(ready: bool, created: Instant) -> SessionEntry {
        SessionEntry {
            ready,
            created,
            remote_addr: None,
            rtt: None,
            player: None,
            held: Vec::new(),
        }
    }

    fn id(connection_id: u64) -> NetherSessionId {
        NetherSessionId {
            network_id: "1".to_string(),
            connection_id,
        }
    }

    #[test]
    fn unestablished_sessions_past_the_deadline_expire() {
        let now = Instant::now();
        let establish = Duration::from_secs(5);
        let mut sessions = HashMap::new();
        sessions.insert(id(1), entry(false, now - Duration::from_secs(10)));
        sessions.insert(id(2), entry(true, now - Duration::from_secs(10)));
        sessions.insert(id(3), entry(false, now));

        let expired = expired_unestablished(&mut sessions, establish, now);

        assert_eq!(expired, vec![id(1)]);
        assert!(!sessions.contains_key(&id(1)));
        assert_eq!(sessions.len(), 2);
    }
}
