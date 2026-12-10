<br />
<div align="center">

# NetherNet

The WebRTC-based network protocol used in newer versions of Minecraft. It provides LAN discovery and secure peer-to-peer (P2P) connectivity.

[![rust][rust_badge_url]][rust_url]
[![transport][transport_badge_url]][transport_url]
[![license][license_badge_url]][license_url]

</div>

<!-- BADGES -->
[transport_badge_url]: https://img.shields.io/badge/transport-nethernet-black?style=flat-square
[transport_url]: https://github.com/Mojang/bedrock-protocol-docs

[rust_badge_url]: https://img.shields.io/badge/rust-2024-%23D34516?style=flat-square&logo=rust&logoColor=%23D34516&labelColor=white
[rust_url]: https://rust-lang.org/

[license_badge_url]: https://img.shields.io/github/license/bedrock-crustaceans/nethernet?style=flat-square
[license_url]: https://github.com/bedrock-crustaceans/nethernet/blob/main/LICENSE
<!-- BADGES -->

### Crates

- **[`nethernet`](https://github.com/bedrock-crustaceans/nethernet/tree/main/nethernet)** - a pure sans-io implementation: wire formats, identity assertions, signaling, and the WebRTC session itself (ICE, DTLS, SCTP and data channels).
- **[`nethernet-tokio`](https://github.com/bedrock-crustaceans/nethernet/tree/main/nethernet-tokio)** - an async tokio wrapper over the sans-io crate.
- **[`bevy-nethernet`](https://github.com/bedrock-crustaceans/nethernet/tree/main/bevy-nethernet)** - a Bevy plugin wrapping the sans-io crate directly.

### Features

- Secure communication over WebRTC (DTLS and SCTP)
- LAN server discovery, with retransmission of unanswered signals
- Signaling over LAN discovery or over the HTTP endpoint of a dedicated server, as a client and as a server
- Identity assertions: offers are validated against the fingerprints they carry, and answers are signed with the server's identity
- Candidate inference for peers that gathered nothing a host on another network can reach
- Connection limits and trusted proxies on the HTTP endpoint

### Installation

```toml
[dependencies]
nethernet = "0.1"          # sans-io core
nethernet-tokio = "0.1"    # tokio client and server
bevy-nethernet = "0.1"     # Bevy plugins
```

### Usage

Tokio LAN server:

```rust
let signaling = LanSignaling::new(rand::random(), "0.0.0.0:7551".parse()?).await?;
signaling.set_server_data(ServerData::new("My Server".into(), "My World".into()));

let mut server = NetherServer::bind(signaling).await?;
loop {
    let AcceptedSession { session, mut reliable, .. } = server.accept().await?;
    tokio::spawn(async move {
        while let Ok(Some(packet)) = reliable.recv().await {
            let _ = session.send(packet).await;
        }
    });
}
```

Tokio LAN client:

```rust
let signaling = LanSignaling::new(rand::random(), "0.0.0.0:0".parse()?).await?;
tokio::time::sleep(Duration::from_secs(3)).await;

let servers = signaling.discover().await;
let Some(network_id) = servers.keys().next().copied() else {
    return Ok(());
};

let mut client = NetherClient::connect(signaling, network_id.to_string()).await?;
client.send(Bytes::from_static(b"hello")).await?;
let reply = client.recv().await?;
```

Bevy: see [`bevy-nethernet`](https://github.com/bedrock-crustaceans/nethernet/tree/main/bevy-nethernet).

### Dedicated servers

Dedicated servers are joined by signaling over HTTP:

```rust
let signaling = HttpSignalingServer::bind(
    "0.0.0.0:19132".parse()?,
    HttpServerConfig {
        network_id: "1234".to_string(),
        tls: Some(nethernet_tokio::util::tls::from_pem("fullchain.pem", "key.pem").await?),
        ..Default::default()
    },
)
.await?;

let identity = nethernet_tokio::util::identity::from_pem_or_create("identity.pem", "example.com").await?;
let config = ConnectionConfig {
    identity: Some(Arc::new(identity)),
    ..Default::default()
};

let mut server = NetherServer::bind_with(signaling, config).await?;
let AcceptedSession { session, .. } = server.accept().await?;
```

Vanilla clients only accept answers signed by the server's identity, so HTTP signaling requires
one: `from_pem_or_create` creates it on first use, and it should be kept between restarts, as
clients pin its key.

### Examples

```bash
cargo run -p nethernet-tokio --example server    # LAN server
cargo run -p nethernet-tokio --example client    # LAN client
cargo run -p nethernet-tokio --example scanner   # list servers on the local network
```

### License

This project is licensed under the Apache License 2.0. See the [LICENSE](https://github.com/bedrock-crustaceans/nethernet/blob/main/LICENSE) file for details.
