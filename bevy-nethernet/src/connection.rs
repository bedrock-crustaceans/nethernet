use bevy_platform::cell::SyncCell;
use nethernet::connection::{Connection, ConnectionInput};
use nethernet::protocol::Signal;
use nethernet::sans::Sans;
use nethernet::session::{Channel, SessionEvent, SessionOutput};
use nethernet::util::stun;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const MAX_DATAGRAMS_PER_CALL: usize = 4096;

const RTT_REPORT_INTERVAL: Duration = Duration::from_secs(1);

pub(crate) enum ConnectionEvent {
    Ready(Option<SocketAddr>),
    Rtt(Duration),
    Message(Channel, Box<[u8]>),
    Failed,
}

struct Entry {
    connection: SyncCell<Connection>,
    local_ufrag: String,
    remote_addr: Option<SocketAddr>,
    wait: Instant,
    reported_rtt: Option<Duration>,
    rtt_reported_at: Option<Instant>,
}

pub(crate) struct SessionPool<K> {
    socket: UdpSocket,
    buf: Box<[u8]>,
    entries: HashMap<K, Entry>,
    router: Router<K>,
}

impl<K> SessionPool<K>
where
    K: Eq + Hash + Clone,
{
    pub(crate) fn new(socket: UdpSocket) -> std::io::Result<Self> {
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket,
            buf: vec![0u8; 65536].into_boxed_slice(),
            entries: HashMap::new(),
            router: Router::default(),
        })
    }

    pub(crate) fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub(crate) fn add(&mut self, id: K, connection: Connection, local_ufrag: String) {
        self.router.register_ufrag(local_ufrag.clone(), id.clone());
        self.entries.insert(
            id,
            Entry {
                connection: SyncCell::new(connection),
                local_ufrag,
                remote_addr: None,
                wait: Instant::now(),
                reported_rtt: None,
                rtt_reported_at: None,
            },
        );
    }

    pub(crate) fn remove(&mut self, id: K) {
        if let Some(entry) = self.entries.remove(&id) {
            self.router
                .release(&id, &entry.local_ufrag, entry.remote_addr);
        }
    }

    pub(crate) fn signal(&mut self, id: K, signal: &Signal) {
        if let Some(entry) = self.entries.get_mut(&id)
            && let Err(e) = entry
                .connection
                .get()
                .handle(ConnectionInput::Signal(signal.clone(), Instant::now()))
        {
            tracing::debug!("signal handling error: {e}");
        }
    }

    pub(crate) fn send(&mut self, id: K, channel: Channel, data: Box<[u8]>) {
        if let Some(entry) = self.entries.get_mut(&id) {
            let input = ConnectionInput::Send(channel, data.into(), Instant::now());
            if let Err(e) = entry.connection.get().handle(input) {
                tracing::debug!("send error: {e}");
            }
        }
    }

    pub(crate) fn next_timeout(&self) -> Option<Duration> {
        let now = Instant::now();
        self.entries
            .values()
            .map(|entry| entry.wait.saturating_duration_since(now))
            .min()
    }

    pub(crate) fn drive(&mut self, events: &mut Vec<(K, ConnectionEvent)>) {
        self.receive();
        self.advance(events);
    }

    fn receive(&mut self) {
        for _ in 0..MAX_DATAGRAMS_PER_CALL {
            let (len, from) = match self.socket.recv_from(&mut self.buf) {
                Ok(received) => received,
                Err(e) if e.kind() == ErrorKind::WouldBlock => return,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => {
                    tracing::debug!("recv error: {e}");
                    continue;
                }
            };
            for id in self.router.route(from, &self.buf[..len]) {
                if let Some(entry) = self.entries.get_mut(&id) {
                    let input =
                        ConnectionInput::Packet(self.buf[..len].into(), from, Instant::now());
                    if let Err(e) = entry.connection.get().handle(input) {
                        tracing::debug!("packet handling error: {e}");
                    }
                }
            }
        }
    }

    fn advance(&mut self, events: &mut Vec<(K, ConnectionEvent)>) {
        let now = Instant::now();
        let mut failed = Vec::new();
        for (id, entry) in self.entries.iter_mut() {
            if let Err(e) = entry.connection.get().handle(ConnectionInput::Timeout(now)) {
                tracing::debug!("timeout handling error: {e}");
            }

            if entry.remote_addr.is_none()
                && let Some(addr) = entry.connection.get().remote_addr()
            {
                entry.remote_addr = Some(addr);
                self.router.claim_addr(addr, id);
            }

            while let Some(output) = entry.connection.get().poll() {
                match output {
                    SessionOutput::Send(data, to) => {
                        if entry.remote_addr.is_none() {
                            self.router.note_sent(to, id);
                        }
                        let _ = self.socket.send_to(&data, to);
                    }
                    SessionOutput::Event(SessionEvent::Ready) => {
                        let ready = ConnectionEvent::Ready(entry.connection.get().remote_addr());
                        events.push((id.clone(), ready));
                    }
                    SessionOutput::Event(SessionEvent::Failed) => failed.push(id.clone()),
                    SessionOutput::Message(channel, data) => {
                        let message = ConnectionEvent::Message(channel, data.into_boxed_slice());
                        events.push((id.clone(), message));
                    }
                    SessionOutput::Wait(wait) => entry.wait = now + wait,
                }
            }

            if let Some(rtt) = entry.connection.get().rtt()
                && entry.reported_rtt != Some(rtt)
                && entry
                    .rtt_reported_at
                    .is_none_or(|at| now.saturating_duration_since(at) >= RTT_REPORT_INTERVAL)
            {
                entry.reported_rtt = Some(rtt);
                entry.rtt_reported_at = Some(now);
                events.push((id.clone(), ConnectionEvent::Rtt(rtt)));
            }
        }

        for id in failed {
            self.remove(id.clone());
            events.push((id, ConnectionEvent::Failed));
        }
    }
}

struct Router<K> {
    by_addr: HashMap<SocketAddr, K>,
    provisional: HashMap<SocketAddr, HashSet<K>>,
    by_ufrag: HashMap<String, K>,
}

impl<K> Default for Router<K> {
    fn default() -> Self {
        Self {
            by_addr: HashMap::new(),
            provisional: HashMap::new(),
            by_ufrag: HashMap::new(),
        }
    }
}

impl<K: Eq + Hash + Clone> Router<K> {
    fn route(&self, from: SocketAddr, datagram: &[u8]) -> Vec<K> {
        if let Some(id) = self.by_addr.get(&from) {
            return vec![id.clone()];
        }
        if !stun::is_stun(datagram) {
            return Vec::new();
        }
        if let Some(ufrag) = stun::local_ufrag(datagram)
            && let Some(id) = self.by_ufrag.get(&ufrag)
        {
            return vec![id.clone()];
        }
        self.provisional
            .get(&from)
            .map(|ids| ids.iter().cloned().collect())
            .unwrap_or_default()
    }

    fn register_ufrag(&mut self, ufrag: String, id: K) {
        self.by_ufrag.insert(ufrag, id);
    }

    fn claim_addr(&mut self, addr: SocketAddr, id: &K) {
        self.by_addr.entry(addr).or_insert_with(|| id.clone());
    }

    fn note_sent(&mut self, addr: SocketAddr, id: &K) {
        self.provisional.entry(addr).or_default().insert(id.clone());
    }

    fn release(&mut self, id: &K, ufrag: &str, addr: Option<SocketAddr>) {
        self.by_ufrag.remove(ufrag);
        if let Some(addr) = addr
            && self.by_addr.get(&addr) == Some(id)
        {
            self.by_addr.remove(&addr);
        }
        self.provisional.retain(|_, ids| {
            ids.remove(id);
            !ids.is_empty()
        });
    }
}

#[cfg(test)]
mod routing_tests {
    use super::*;
    use nethernet::connection::IceMode;
    use nethernet::session::Session;
    use std::collections::VecDeque;

    type Outbox = VecDeque<(SocketAddr, SocketAddr, Vec<u8>)>;

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    #[test]
    fn a_second_session_cannot_take_a_claimed_address() {
        let mut router = Router::default();
        router.claim_addr(addr(1), &"victim");
        router.claim_addr(addr(1), &"hostile");

        assert_eq!(router.route(addr(1), &[]), vec!["victim"]);
    }

    #[test]
    fn removing_a_session_leaves_another_sessions_address() {
        let mut router = Router::default();
        router.claim_addr(addr(1), &"victim");
        router.release(&"hostile", "x", Some(addr(1)));

        assert_eq!(router.route(addr(1), &[]), vec!["victim"]);

        router.release(&"victim", "y", Some(addr(1)));
        assert_eq!(router.route(addr(1), &[]), Vec::<&str>::new());
    }

    const BINDING_RESPONSE: [u8; 20] = [
        0x01, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
    ];

    fn sorted(mut ids: Vec<&'static str>) -> Vec<&'static str> {
        ids.sort();
        ids
    }

    #[test]
    fn a_hostile_session_that_noted_an_address_first_does_not_hide_the_reply_from_the_victim() {
        let mut router = Router::default();
        router.note_sent(addr(1), &"hostile");
        router.note_sent(addr(1), &"victim");

        let routed = sorted(router.route(addr(1), &BINDING_RESPONSE));
        assert_eq!(routed, vec!["hostile", "victim"]);
    }

    #[test]
    fn a_non_stun_datagram_from_a_provisional_address_reaches_no_session() {
        let mut router = Router::default();
        router.note_sent(addr(1), &"first");
        router.note_sent(addr(1), &"second");

        assert!(router.route(addr(1), b"dtls or sctp bytes").is_empty());
    }

    #[test]
    fn a_selected_session_receives_non_stun_from_its_selected_address() {
        let mut router = Router::default();
        router.note_sent(addr(1), &"hostile");
        router.claim_addr(addr(1), &"victim");

        assert_eq!(router.route(addr(1), b"dtls or sctp bytes"), vec!["victim"]);
    }

    #[test]
    fn releasing_a_session_removes_only_its_own_provisional_membership() {
        let mut router = Router::default();
        router.note_sent(addr(1), &"first");
        router.note_sent(addr(1), &"second");

        router.release(&"second", "x", None);
        assert_eq!(router.route(addr(1), &BINDING_RESPONSE), vec!["first"]);
        router.release(&"first", "y", None);
        assert!(router.route(addr(1), &BINDING_RESPONSE).is_empty());
        assert!(router.provisional.is_empty());
    }

    struct Peer {
        connection: Connection,
        router: Router<u8>,
        selected: bool,
        ready: bool,
        local: SocketAddr,
    }

    impl Peer {
        fn new(connection: Connection, ufrag: String, local: SocketAddr) -> Self {
            let mut router = Router::default();
            router.register_ufrag(ufrag, 0);
            Self {
                connection,
                router,
                selected: false,
                ready: false,
                local,
            }
        }

        fn pump(&mut self, now: Instant, outbox: &mut Outbox) {
            self.connection
                .handle(ConnectionInput::Timeout(now))
                .unwrap();
            if !self.selected
                && let Some(selected) = self.connection.remote_addr()
            {
                self.selected = true;
                self.router.claim_addr(selected, &0);
            }
            while let Some(output) = self.connection.poll() {
                match output {
                    SessionOutput::Send(data, to) => {
                        if !self.selected {
                            self.router.note_sent(to, &0);
                        }
                        outbox.push_back((self.local, to, data));
                    }
                    SessionOutput::Event(SessionEvent::Ready) => self.ready = true,
                    _ => {}
                }
            }
        }

        fn receive(&mut self, from: SocketAddr, data: Vec<u8>, now: Instant) {
            if !self.router.route(from, &data).is_empty() {
                let _ = self
                    .connection
                    .handle(ConnectionInput::Packet(data.into(), from, now));
            }
        }
    }

    #[test]
    fn two_sessions_become_ready_through_the_shared_socket_routing() {
        let mut now = Instant::now();
        let (client_session, client_description) = Session::new(addr(40200), true, now).unwrap();
        let client_ufrag = client_description.ice.ufrag.clone();
        let (client, offers) = Connection::connect(
            client_session,
            client_description,
            7,
            "net".to_string(),
            IceMode::Full,
        );
        let offer = offers.into_iter().next().unwrap();

        let (server_session, server_description) = Session::new(addr(40201), false, now).unwrap();
        let server_ufrag = server_description.ice.ufrag.clone();
        let (remote_description, remote_candidates) = Connection::parse_offer(&offer).unwrap();
        let (server, answers) = Connection::accept(
            server_session,
            server_description,
            &offer,
            remote_description,
            remote_candidates,
            IceMode::Full,
            now,
        )
        .unwrap();
        let answer = answers.into_iter().next().unwrap();

        let mut client = Peer::new(client, client_ufrag, addr(40200));
        client
            .connection
            .handle(ConnectionInput::Signal(answer, now))
            .unwrap();
        let mut server = Peer::new(server, server_ufrag, addr(40201));

        let mut outbox = Outbox::new();
        for _ in 0..5000 {
            client.pump(now, &mut outbox);
            server.pump(now, &mut outbox);
            let progressed = !outbox.is_empty();
            while let Some((from, to, data)) = outbox.pop_front() {
                if to == client.local {
                    client.receive(from, data, now);
                } else {
                    server.receive(from, data, now);
                }
            }
            if client.ready && server.ready {
                break;
            }
            if !progressed {
                now += Duration::from_millis(5);
            }
        }

        assert!(client.ready, "client never became ready");
        assert!(server.ready, "server never became ready");
    }
}
