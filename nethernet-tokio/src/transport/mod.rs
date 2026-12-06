//! Client and server connections over a signaling backend.
pub mod client;
mod pending;
pub mod server;
pub(crate) mod shared;

pub use client::NetherClient;
pub use nethernet::connection::Timeouts;
pub use server::NetherServer;

use nethernet::identity::{ServerIdentity, TokenTrust};
use nethernet::protocol::constants::{DEFAULT_MAX_PENDING, DEFAULT_MAX_PENDING_PER_NETWORK_ID};
use nethernet::util::endpoint::advertisable;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

pub(crate) fn local_bind_addr() -> SocketAddr {
    let probe = || -> std::io::Result<IpAddr> {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        socket.connect((Ipv4Addr::new(8, 8, 8, 8), 80))?;
        socket.local_addr().map(|addr| addr.ip())
    };

    SocketAddr::new(probe().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)), 0)
}
/// The IPv4 addresses a peer may be able to reach this host on, default route first.
pub(crate) fn advertisable_addresses(primary: IpAddr) -> Vec<IpAddr> {
    let mut found = vec![primary];
    for interface in if_addrs::get_if_addrs().unwrap_or_default() {
        let ip = interface.ip();
        if ip.is_ipv4()
            && !interface.is_loopback()
            && advertisable(ip, false)
            && !found.contains(&ip)
        {
            found.push(ip);
        }
    }
    found
}

pub(crate) fn advertised_media(
    bound: SocketAddr,
    advertised_ip: Option<IpAddr>,
) -> (SocketAddr, Vec<IpAddr>) {
    match advertised_ip {
        Some(ip) => (SocketAddr::new(ip, bound.port()), vec![ip]),
        None if bound.ip().is_unspecified() => {
            let primary = local_bind_addr().ip();
            (
                SocketAddr::new(primary, bound.port()),
                advertisable_addresses(primary),
            )
        }
        None => (bound, vec![bound.ip()]),
    }
}

use tokio_util::sync::CancellationToken;

/// Settings shared by NetherClient::connect_with and NetherServer::bind_with.
#[derive(Clone)]
pub struct ConnectionConfig {
    /// Deadlines for the stages of negotiation.
    pub timeouts: Timeouts,

    /// Aborts client negotiation when cancelled.
    pub cancel_token: CancellationToken,

    /// Client offers made when negotiation times out; 0 counts as 1.
    pub attempts: u32,

    /// Server identity that signs answers; HTTP signaling needs it unless allow_unsigned_answers is set.
    pub identity: Option<Arc<ServerIdentity>>,

    /// Answers without a signature, which the vanilla client refuses (guide section 5.2).
    pub allow_unsigned_answers: bool,

    /// How the server authenticates offers; None skips validation.
    pub token_trust: Option<TokenTrust>,

    /// How the client authenticates the server's answer; None accepts any answer.
    /// When set, an answer without a valid identity fails the dial.
    pub server_trust: Option<TokenTrust>,

    /// Adds candidates from the signaling source address when an offer has no routable host candidate.
    pub infer_peer_candidates: bool,

    /// Offers answered but not yet established; more are refused with IncomingConnectionIgnored.
    pub max_pending: usize,

    /// The same cap for offers from one network id.
    pub max_pending_per_network_id: usize,

    /// Server only, NetherClient ignores it: one UDP socket bound here serves every session, and
    /// `0.0.0.0:0` gives one shared random port. None binds an ephemeral socket per session.
    pub media_addr: Option<SocketAddr>,

    pub advertised_ip: Option<IpAddr>,
}

impl Default for ConnectionConfig {
    fn default() -> Self {
        Self {
            timeouts: Timeouts::default(),
            cancel_token: CancellationToken::new(),
            attempts: 3,
            identity: None,
            allow_unsigned_answers: false,
            token_trust: None,
            server_trust: None,
            infer_peer_candidates: true,
            max_pending: DEFAULT_MAX_PENDING,
            max_pending_per_network_id: DEFAULT_MAX_PENDING_PER_NETWORK_ID,
            media_addr: None,
            advertised_ip: None,
        }
    }
}

impl fmt::Debug for ConnectionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionConfig")
            .field("timeouts", &self.timeouts)
            .field("attempts", &self.attempts)
            .field("identity", &self.identity.is_some())
            .field("allow_unsigned_answers", &self.allow_unsigned_answers)
            .field("token_trust", &self.token_trust.is_some())
            .field("server_trust", &self.server_trust.is_some())
            .field("infer_peer_candidates", &self.infer_peer_candidates)
            .field("max_pending", &self.max_pending)
            .field(
                "max_pending_per_network_id",
                &self.max_pending_per_network_id,
            )
            .field("media_addr", &self.media_addr)
            .field("advertised_ip", &self.advertised_ip)
            .finish()
    }
}
