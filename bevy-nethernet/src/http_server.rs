//! HTTP signaling server polled once per frame, with sessions over a shared UDP socket.
use crate::connection::{ConnectionEvent, SessionPool};
use crate::http_stream::{Drain, HttpStream, ServerTls, Shutdown};
use crate::http_wire;
use crate::pending::{PendingLimits, admits_offer};
use crate::server::{NetherSessionId, deliver};
use crate::socket::{MediaConfig, bind_media};
use crate::tcp_wire::Inbound;
use bevy_app::prelude::*;
use bevy_ecs::prelude::*;
use http::{Response, StatusCode};
use nethernet::admission::{Answered, OfferPolicy};
use nethernet::connection::{IceMode, Timeouts};
use nethernet::prelude::{
    HttpSignaler, HttpSignalerConfig, HttpSignalerInput, HttpSignalerOutput, Offer, PlayerInfo,
    RejectReason, Sans, ServerData, ServerIdentity, TokenTrust,
};
use nethernet::session::Channel;
use std::collections::{HashMap, VecDeque};
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

const MAX_ACCEPTS_PER_TICK: usize = 64;
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

pub struct NetherHttpServerPlugin;

impl Plugin for NetherHttpServerPlugin {
    fn build(&self, app: &mut App) {
        app.add_message::<NetherHttpServerEvent>();
        app.add_systems(
            PreUpdate,
            Self::update
                .in_set(NetherHttpServerSet)
                .run_if(resource_exists::<NetherHttpServer>),
        );
    }
}

impl NetherHttpServerPlugin {
    fn update(
        mut server: ResMut<NetherHttpServer>,
        mut events: MessageWriter<NetherHttpServerEvent>,
    ) {
        server.update();

        while let Some(event) = server.next_event() {
            events.write(event);
        }
    }
}

/// Set holding the system that polls sockets and emits events.
#[derive(SystemSet, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NetherHttpServerSet;

/// SessionConnected fires once both data channels are open; SessionDisconnected when the session ends.
#[derive(Message, Clone, Debug)]
pub enum NetherHttpServerEvent {
    SessionConnected(NetherSessionId),
    SessionDisconnected(NetherSessionId),
}

struct TcpConn {
    stream: HttpStream,
    close_after_write: bool,
    requested: bool,
    last_active: Instant,
}

impl TcpConn {
    fn refuse(&mut self, status: StatusCode) {
        let response = Response::builder()
            .status(status)
            .body(String::new())
            .expect("a status and an empty body are always a valid response");
        self.stream
            .queue(&http_wire::ResponseWriter::encode(&response));
        self.close_after_write = true;
        self.stream.inbound.clear();
    }
}

struct SessionEntry {
    ready: bool,
    created: Instant,
    remote_addr: Option<SocketAddr>,
    rtt: Option<Duration>,
    player: Option<Arc<PlayerInfo>>,
    held: Vec<(Channel, Box<[u8]>)>,
    host: Option<String>,
}

#[derive(Resource)]
pub struct NetherHttpServer {
    listener: TcpListener,
    signaler: HttpSignaler,
    pool: SessionPool<NetherSessionId>,
    signaler_due: Option<Instant>,
    session_local_addr: SocketAddr,
    advertised_addrs: Vec<IpAddr>,
    identity: Option<ServerIdentity>,
    warned_missing_identity: bool,
    allow_unsigned_answers: bool,
    warned_unsigned_answers: bool,
    infer_peer_candidates: bool,
    pending_limits: PendingLimits,
    timeouts: Timeouts,
    idle_timeout: Duration,
    tls: ServerTls,
    next_conn_id: u64,
    connections: HashMap<u64, TcpConn>,
    sessions: HashMap<NetherSessionId, SessionEntry>,
    received: VecDeque<(NetherSessionId, Box<[u8]>)>,
    received_unreliable: VecDeque<(NetherSessionId, Box<[u8]>)>,
    events: VecDeque<NetherHttpServerEvent>,
}

impl NetherHttpServer {
    /// Each TCP connection serves one request and is closed after the response; conf adjusts the HTTP signaler config.
    pub fn bind<T>(bind_addr: SocketAddr, conf: T) -> std::io::Result<Self>
    where
        T: FnOnce(&mut HttpSignalerConfig),
    {
        Self::bind_with(bind_addr, MediaConfig::default(), conf)
    }

    pub fn bind_with<T>(bind_addr: SocketAddr, media: MediaConfig, conf: T) -> std::io::Result<Self>
    where
        T: FnOnce(&mut HttpSignalerConfig),
    {
        let mut config = HttpSignalerConfig::default();
        conf(&mut config);

        let listener = TcpListener::bind(bind_addr)?;
        listener.set_nonblocking(true)?;

        let media = bind_media(media)?;
        let (session_socket, session_local_addr, advertised) =
            (media.socket, media.local_addr, media.advertised);
        tracing::debug!(
            "NetherNet HTTP sessions listen on port {}, advertising {:?}",
            session_local_addr.port(),
            advertised
        );

        Ok(Self {
            listener,
            signaler: HttpSignaler::new(config),
            pool: SessionPool::new(session_socket)?,
            signaler_due: None,
            session_local_addr,
            advertised_addrs: advertised,
            identity: None,
            warned_missing_identity: false,
            allow_unsigned_answers: false,
            warned_unsigned_answers: false,
            infer_peer_candidates: true,
            pending_limits: PendingLimits::default(),
            timeouts: Timeouts::default(),
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            tls: ServerTls::default(),
            next_conn_id: 0,
            connections: HashMap::new(),
            sessions: HashMap::new(),
            received: VecDeque::new(),
            received_unreliable: VecDeque::new(),
            events: VecDeque::new(),
        })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub fn media_addr(&self) -> std::io::Result<SocketAddr> {
        self.pool.local_addr()
    }

    /// Time without traffic before a TCP connection is dropped; defaults to 30 seconds.
    pub fn set_idle_timeout(&mut self, idle_timeout: Duration) {
        self.idle_timeout = idle_timeout;
    }

    /// Signs answers, which the vanilla client requires (guide section 5.2).
    pub fn set_identity(&mut self, identity: ServerIdentity) {
        self.identity = Some(identity);
    }

    /// Without an identity, answers joins unsigned instead of refusing with 503; vanilla clients refuse them.
    pub fn allow_unsigned_answers(&mut self, allow: bool) {
        self.allow_unsigned_answers = allow;
    }

    /// Serves HTTPS; needs the tls feature.
    #[cfg(feature = "tls")]
    pub fn set_tls(&mut self, tls: Arc<rustls::ServerConfig>) {
        self.tls = ServerTls::with_config(tls);
    }

    pub fn set_timeouts(&mut self, timeouts: Timeouts) {
        self.timeouts = timeouts;
    }

    pub fn set_pending_limits(&mut self, limits: PendingLimits) {
        self.pending_limits = limits;
    }

    /// Adds candidates from the request's source address when an offer has no routable host candidate.
    pub fn set_infer_peer_candidates(&mut self, infer: bool) {
        self.infer_peer_candidates = infer;
    }

    pub fn set_server_data(&mut self, data: ServerData) {
        let _ = self
            .signaler
            .handle(HttpSignalerInput::SetServerData(Box::new(data)));
    }

    /// Replaces how later offers are authenticated; `None` skips validation.
    pub fn set_token_trust(&mut self, trust: Option<TokenTrust>) {
        let _ = self
            .signaler
            .handle(HttpSignalerInput::SetTokenTrust(trust));
    }

    pub fn sessions(&self) -> impl Iterator<Item = &NetherSessionId> {
        self.sessions
            .iter()
            .filter(|(_, entry)| entry.ready)
            .map(|(id, _)| id)
    }

    pub fn player(&self, id: &NetherSessionId) -> Option<Arc<PlayerInfo>> {
        self.sessions.get(id)?.player.clone()
    }

    /// The Host header of the request that opened the session.
    pub fn host(&self, id: &NetherSessionId) -> Option<&str> {
        self.sessions.get(id)?.host.as_deref()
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
                .push_back(NetherHttpServerEvent::SessionDisconnected(id.clone()));
        }
    }

    pub fn next_event(&mut self) -> Option<NetherHttpServerEvent> {
        self.events.pop_front()
    }

    pub fn update(&mut self) {
        let now = Instant::now();

        self.accept(now);
        self.pump_connections(now);

        let _ = self.signaler.handle(HttpSignalerInput::Update(now));

        while let Some(output) = self.signaler.poll() {
            self.handle_output(output, now);
        }

        let mut events = Vec::new();
        self.pool.drive(&mut events);
        self.apply_events(events);

        let idle_timeout = self.idle_timeout;
        let idle: Vec<u64> = self
            .connections
            .iter()
            .filter(|(_, conn)| now.saturating_duration_since(conn.last_active) >= idle_timeout)
            .map(|(&id, _)| id)
            .collect();
        for id in idle {
            self.connections.remove(&id);
            let _ = self.signaler.handle(HttpSignalerInput::Closed(id));
        }
        let establish = self.timeouts.establish();
        let mut expired = Vec::new();
        self.sessions.retain(|id, entry| {
            let keep = entry.ready || now.saturating_duration_since(entry.created) < establish;
            if !keep {
                expired.push(id.clone());
            }
            keep
        });
        for id in expired {
            self.pool.remove(id);
        }
    }

    pub fn next_timeout(&self) -> Option<Duration> {
        let now = Instant::now();
        let establish = self.timeouts.establish();
        let establishing = self
            .sessions
            .values()
            .filter(|entry| !entry.ready)
            .map(|entry| (entry.created + establish).saturating_duration_since(now));
        let idle = self
            .connections
            .values()
            .map(|conn| (conn.last_active + self.idle_timeout).saturating_duration_since(now));
        let signaler = self
            .signaler_due
            .map(|due| due.saturating_duration_since(now));
        establishing
            .chain(idle)
            .chain(signaler)
            .chain(self.pool.next_timeout())
            .min()
    }

    fn accept(&mut self, now: Instant) {
        for _ in 0..MAX_ACCEPTS_PER_TICK {
            let (stream, _addr) = match self.listener.accept() {
                Ok(accepted) => accepted,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => break,
            };
            let Ok(peer) = stream.peer_addr() else {
                continue;
            };
            let _ = stream.set_nonblocking(true);

            let id = self.next_conn_id;
            self.next_conn_id += 1;

            self.connections.insert(
                id,
                TcpConn {
                    stream: self.tls.accept(stream),
                    close_after_write: false,
                    requested: false,
                    last_active: now,
                },
            );
            let _ = self
                .signaler
                .handle(HttpSignalerInput::Connected(id, peer, now));
        }
    }

    fn pump_connections(&mut self, now: Instant) {
        let mut closed = Vec::new();
        let mut requests = Vec::new();

        for (&id, conn) in self.connections.iter_mut() {
            if !conn.stream.has_outbound() && conn.close_after_write {
                if conn.stream.close() == Shutdown::Done {
                    closed.push(id);
                }
                continue;
            }

            match conn.stream.drain() {
                Err(_) => {
                    closed.push(id);
                    continue;
                }
                Ok(Drain::Empty | Drain::Blocked) => {}
                Ok(Drain::Partial) => conn.last_active = now,
                Ok(Drain::Complete) => {
                    conn.last_active = now;
                    if conn.close_after_write {
                        if conn.stream.close() == Shutdown::Done {
                            closed.push(id);
                        }
                        continue;
                    }
                }
            }

            match conn.stream.fill() {
                Ok(Inbound::Closed) | Err(_) => {
                    closed.push(id);
                    continue;
                }
                Ok(Inbound::Received) => conn.last_active = now,
                Ok(Inbound::Idle) => {}
            }

            if matches!(conn.stream.establish(), Ok(Inbound::Closed) | Err(_))
                || conn.stream.flush().is_err()
            {
                closed.push(id);
                continue;
            }

            if conn.requested {
                conn.stream.inbound.clear();
                continue;
            }

            match http_wire::RequestReader::parse(&conn.stream.inbound) {
                Ok(http_wire::Parsed::Complete(request)) => {
                    let request = match http_wire::TextBody::request(*request) {
                        Ok(request) => request,
                        Err(error) => {
                            tracing::debug!("refusing an unreadable http request: {error}");
                            conn.refuse(StatusCode::BAD_REQUEST);
                            continue;
                        }
                    };
                    conn.stream.inbound.clear();
                    conn.requested = true;
                    tracing::debug!(
                        "http request {} {} with {} headers",
                        request.method(),
                        request.uri(),
                        request.headers().len()
                    );
                    requests.push((id, request));
                }
                Ok(http_wire::Parsed::Partial)
                    if conn.stream.inbound.len() > http_wire::MAX_BODY =>
                {
                    conn.refuse(StatusCode::PAYLOAD_TOO_LARGE);
                }
                Ok(http_wire::Parsed::Partial) => {}
                Err(error) => {
                    tracing::debug!("refusing an unreadable http request: {error:?}");
                    conn.refuse(match error {
                        http_wire::RequestError::HeaderCountExceeded => {
                            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
                        }
                        http_wire::RequestError::Malformed => StatusCode::BAD_REQUEST,
                        http_wire::RequestError::SizeExceeded => StatusCode::PAYLOAD_TOO_LARGE,
                        http_wire::RequestError::LengthRequired => StatusCode::LENGTH_REQUIRED,
                    });
                }
            }
        }

        for (connection, request) in requests {
            let _ = self.signaler.handle(HttpSignalerInput::Request {
                connection,
                request: Box::new(request),
                now,
            });
        }

        for id in closed {
            self.connections.remove(&id);
            let _ = self.signaler.handle(HttpSignalerInput::Closed(id));
        }
    }

    fn handle_output(&mut self, output: HttpSignalerOutput, now: Instant) {
        match output {
            HttpSignalerOutput::Response {
                connection,
                response,
                ..
            } => {
                if let Some(conn) = self.connections.get_mut(&connection) {
                    conn.stream
                        .queue(&http_wire::ResponseWriter::encode(&response));
                    conn.close_after_write = true;
                }
            }
            HttpSignalerOutput::Close(connection) => {
                if let Some(conn) = self.connections.get_mut(&connection) {
                    conn.close_after_write = true;
                }
            }
            HttpSignalerOutput::Offer(offer) => self.handle_offer(*offer, now),
            HttpSignalerOutput::Wait(wait) => self.signaler_due = Some(now + wait),
        }
    }

    fn handle_offer(&mut self, offer: Offer, now: Instant) {
        if self.identity.is_none() {
            if !self.allow_unsigned_answers {
                if !self.warned_missing_identity {
                    self.warned_missing_identity = true;
                    tracing::warn!(
                        "refusing joins with 503 until NetherHttpServer::set_identity is called"
                    );
                }
                let _ = self.signaler.handle(HttpSignalerInput::Reject {
                    connection_id: offer.connection_id,
                    reason: RejectReason::Unavailable,
                });
                return;
            }
            if !self.warned_unsigned_answers {
                self.warned_unsigned_answers = true;
                tracing::warn!("answering joins without an identity; vanilla clients refuse these");
            }
        }
        let pending = self.sessions.iter().filter(|(_, entry)| !entry.ready);
        let pending = pending.map(|(id, _)| id.network_id.as_str());
        if !admits_offer(pending, &offer.network_id, self.pending_limits) {
            tracing::debug!(
                "Refusing offer from {}: pending offers exceed the limit",
                offer.network_id
            );
            let _ = self.signaler.handle(HttpSignalerInput::Reject {
                connection_id: offer.connection_id,
                reason: RejectReason::Unavailable,
            });
            return;
        }

        let mut policy = OfferPolicy::new(IceMode::Full)
            .with_inferred_peer_candidates(self.infer_peer_candidates);
        policy = policy.with_establish_deadline(self.timeouts.establish());
        if let Some(identity) = &self.identity {
            policy = policy.with_identity(identity);
        }

        let signaled_player = offer.player.clone().map(|player| Arc::new(*player));
        let answered = policy
            .admit(&offer.signal(), offer.client_address, SystemTime::now())
            .and_then(|admitted| {
                admitted.answer_advertising(self.session_local_addr, &self.advertised_addrs, now)
            });
        match answered {
            Ok(Answered {
                connection,
                signals,
                local_ufrag,
                player,
                ..
            }) => {
                let Some(answer) = signals.into_iter().next() else {
                    let _ = self.signaler.handle(HttpSignalerInput::Reject {
                        connection_id: offer.connection_id,
                        reason: RejectReason::Unavailable,
                    });
                    return;
                };
                tracing::debug!(
                    "answering {} with candidates {:?}",
                    offer.network_id,
                    answer
                        .data
                        .lines()
                        .filter(|line| line.contains("candidate:"))
                        .collect::<Vec<_>>()
                );
                let _ = self.signaler.handle(HttpSignalerInput::Answer {
                    connection_id: offer.connection_id,
                    sdp: answer.data,
                });
                let id = NetherSessionId {
                    network_id: offer.network_id,
                    connection_id: offer.connection_id,
                };
                self.pool.add(id.clone(), connection, local_ufrag);
                self.sessions.insert(
                    id,
                    SessionEntry {
                        ready: false,
                        created: now,
                        remote_addr: None,
                        rtt: None,
                        player: player.map(Arc::new).or(signaled_player),
                        host: offer.host,
                        held: Vec::new(),
                    },
                );
            }
            Err(e) => {
                tracing::debug!("Refusing offer from {}: {}", offer.network_id, e);
                let _ = self.signaler.handle(HttpSignalerInput::Reject {
                    connection_id: offer.connection_id,
                    reason: RejectReason::from(e.code()),
                });
            }
        }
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
                        .push_back(NetherHttpServerEvent::SessionConnected(id.clone()));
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
}

#[cfg(test)]
mod held_message_tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn messages_before_both_channels_open_arrive_after_the_session_connects() {
        let mut server =
            NetherHttpServer::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), |_| {}).unwrap();
        let id = NetherSessionId {
            network_id: "1".to_string(),
            connection_id: 7,
        };
        server.sessions.insert(
            id.clone(),
            SessionEntry {
                ready: false,
                created: Instant::now(),
                remote_addr: None,
                rtt: None,
                player: None,
                host: None,
                held: Vec::new(),
            },
        );

        server.apply_events(vec![(
            id.clone(),
            ConnectionEvent::Message(Channel::Reliable, Box::from(*b"first")),
        )]);
        assert!(server.recv().is_none());
        assert!(server.next_event().is_none());

        server.apply_events(vec![
            (id.clone(), ConnectionEvent::Ready(None)),
            (
                id.clone(),
                ConnectionEvent::Message(Channel::Reliable, Box::from(*b"second")),
            ),
        ]);

        assert!(
            matches!(server.next_event(), Some(NetherHttpServerEvent::SessionConnected(connected)) if connected == id)
        );
        assert_eq!(
            server.recv().map(|(_, data)| data),
            Some(Box::from(*b"first"))
        );
        assert_eq!(
            server.recv().map(|(_, data)| data),
            Some(Box::from(*b"second"))
        );
    }
}
