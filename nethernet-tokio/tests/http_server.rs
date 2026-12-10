use bytes::Bytes;
use nethernet_tokio::signaling::http::{HttpServerConfig, HttpSignaling, HttpSignalingServer};
use nethernet_tokio::{
    AcceptedSession, ConnectionConfig, NetherClient, NetherError, NetherServer, ServerData,
};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use nethernet::prelude::{HttpSignalerConfig, IpRangeSet, ServerIdentity, TokenTrust};

const NETWORK_ID: &str = "1234";

fn server_config() -> HttpServerConfig {
    HttpServerConfig {
        network_id: NETWORK_ID.to_string(),
        signaler: HttpSignalerConfig {
            answer_timeout: Duration::from_secs(5),
            ..Default::default()
        },
        ..Default::default()
    }
}

fn client_config() -> ConnectionConfig {
    ConnectionConfig {
        identity: Some(Arc::new(
            ServerIdentity::generate("client", std::time::SystemTime::now()).unwrap(),
        )),
        ..Default::default()
    }
}

fn http_client() -> reqwest::ClientBuilder {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    reqwest::Client::builder()
}

fn server_connection_config() -> ConnectionConfig {
    ConnectionConfig {
        identity: Some(Arc::new(
            ServerIdentity::generate("server", std::time::SystemTime::now()).unwrap(),
        )),
        ..Default::default()
    }
}

async fn serve(config: HttpServerConfig) -> (String, NetherServer) {
    let signaling = HttpSignalingServer::bind("127.0.0.1:0".parse().unwrap(), config)
        .await
        .unwrap();
    signaling.set_server_data(ServerData::new("test".into(), "world".into()));

    let addr = signaling.local_addr();
    let listener = NetherServer::bind_with(signaling, server_connection_config())
        .await
        .unwrap();

    (format!("http://{addr}"), listener)
}

#[tokio::test(flavor = "multi_thread")]
async fn offer_is_negotiated_over_the_endpoint() {
    let (url, mut listener) = serve(server_config()).await;

    let asked_host = url.trim_start_matches("http://").to_string();
    tokio::spawn(async move {
        let AcceptedSession {
            session,
            mut reliable,
            ..
        } = listener.accept().await.unwrap();
        assert!(session.player().await.is_some());
        assert_eq!(session.host().await, Some(asked_host));

        while let Ok(Some(data)) = reliable.recv().await {
            session.send(data).await.unwrap();
        }
    });

    let signaling = HttpSignaling::new(NETWORK_ID.to_string()).unwrap();
    let mut stream = tokio::time::timeout(
        Duration::from_secs(20),
        NetherClient::connect_with(signaling, url, client_config()),
    )
    .await
    .expect("negotiation timed out")
    .expect("failed to connect");

    stream.send(Bytes::from_static(b"hello")).await.unwrap();

    let echoed = tokio::time::timeout(Duration::from_secs(5), stream.recv())
        .await
        .expect("echo timed out")
        .unwrap();
    assert_eq!(echoed.as_deref(), Some(&b"hello"[..]));

    stream.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn sessions_sharing_one_media_socket_each_receive_their_own_messages() {
    let media = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let media_addr = media.local_addr().unwrap();
    drop(media);

    let signaling = HttpSignalingServer::bind("127.0.0.1:0".parse().unwrap(), server_config())
        .await
        .unwrap();
    let url = format!("http://{}", signaling.local_addr());
    let mut listener = NetherServer::bind_with(
        signaling,
        ConnectionConfig {
            media_addr: Some(media_addr),
            ..server_connection_config()
        },
    )
    .await
    .unwrap();

    tokio::spawn(async move {
        while let Ok(AcceptedSession {
            session,
            mut reliable,
            ..
        }) = listener.accept().await
        {
            tokio::spawn(async move {
                while let Ok(Some(data)) = reliable.recv().await {
                    session.send(data).await.unwrap();
                }
            });
        }
    });

    let mut streams = Vec::new();
    for _ in 0..2 {
        let signaling = HttpSignaling::new(NETWORK_ID.to_string()).unwrap();
        let stream = tokio::time::timeout(
            Duration::from_secs(20),
            NetherClient::connect_with(signaling, url.clone(), client_config()),
        )
        .await
        .expect("negotiation timed out")
        .expect("failed to connect");
        assert_eq!(stream.remote_addr().await.socket_addr, Some(media_addr));
        streams.push(stream);
    }

    for (i, stream) in streams.iter_mut().enumerate() {
        let message = Bytes::from(format!("hello {i}"));
        stream.send(message.clone()).await.unwrap();
        let echoed = tokio::time::timeout(Duration::from_secs(5), stream.recv())
            .await
            .expect("echo timed out")
            .unwrap();
        assert_eq!(echoed, Some(message));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_reaches_the_media_socket_through_the_advertised_ip() {
    let signaling = HttpSignalingServer::bind("127.0.0.1:0".parse().unwrap(), server_config())
        .await
        .unwrap();
    let url = format!("http://{}", signaling.local_addr());
    let media = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = media.local_addr().unwrap().port();
    drop(media);
    let mut listener = NetherServer::bind_with(
        signaling,
        ConnectionConfig {
            media_addr: Some(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))),
            advertised_ip: Some(Ipv4Addr::LOCALHOST.into()),
            ..server_connection_config()
        },
    )
    .await
    .unwrap();
    tokio::spawn(async move { while listener.accept().await.is_ok() {} });

    let signaling = HttpSignaling::new(NETWORK_ID.to_string()).unwrap();
    let stream = tokio::time::timeout(
        Duration::from_secs(20),
        NetherClient::connect_with(signaling, url, client_config()),
    )
    .await
    .expect("negotiation timed out")
    .expect("failed to connect");

    assert_eq!(
        stream.remote_addr().await.socket_addr,
        Some(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_accepted_session_on_a_shared_media_socket_outlives_the_server() {
    let signaling = HttpSignalingServer::bind("127.0.0.1:0".parse().unwrap(), server_config())
        .await
        .unwrap();
    let url = format!("http://{}", signaling.local_addr());
    let mut listener = NetherServer::bind_with(
        signaling,
        ConnectionConfig {
            media_addr: Some("127.0.0.1:0".parse().unwrap()),
            ..server_connection_config()
        },
    )
    .await
    .unwrap();

    let client = tokio::spawn(async move {
        let signaling = HttpSignaling::new(NETWORK_ID.to_string()).unwrap();
        NetherClient::connect_with(signaling, url, client_config()).await
    });
    let AcceptedSession {
        session,
        mut reliable,
        ..
    } = tokio::time::timeout(Duration::from_secs(20), listener.accept())
        .await
        .expect("accept timed out")
        .unwrap();
    let mut stream = tokio::time::timeout(Duration::from_secs(20), client)
        .await
        .expect("negotiation timed out")
        .unwrap()
        .expect("failed to connect");
    drop(listener);

    tokio::spawn(async move {
        while let Ok(Some(data)) = reliable.recv().await {
            session.send(data).await.unwrap();
        }
    });

    stream
        .send(Bytes::from_static(b"still here"))
        .await
        .unwrap();
    let echoed = tokio::time::timeout(Duration::from_secs(5), stream.recv())
        .await
        .expect("echo timed out")
        .unwrap();
    assert_eq!(echoed.as_deref(), Some(&b"still here"[..]));
}

#[tokio::test(flavor = "multi_thread")]
async fn binding_an_http_server_without_an_identity_is_refused() {
    let signaling = HttpSignalingServer::bind("127.0.0.1:0".parse().unwrap(), server_config())
        .await
        .unwrap();

    let result = NetherServer::bind_with(signaling, ConnectionConfig::default()).await;

    assert!(
        matches!(result, Err(NetherError::IdentityRequired)),
        "an HTTP server without an identity must not bind"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_http_server_without_an_identity_binds_when_unsigned_answers_are_allowed() {
    let config = HttpServerConfig {
        signaler: HttpSignalerConfig {
            answer_timeout: Duration::from_secs(5),
            token_trust: None,
            ..Default::default()
        },
        ..server_config()
    };
    let signaling = HttpSignalingServer::bind("127.0.0.1:0".parse().unwrap(), config)
        .await
        .unwrap();
    let url = format!("http://{}", signaling.local_addr());
    let connection_config = ConnectionConfig {
        allow_unsigned_answers: true,
        ..Default::default()
    };
    let mut listener = NetherServer::bind_with(signaling, connection_config)
        .await
        .expect("an opt-out server without an identity must bind");
    tokio::spawn(async move {
        let _accepted = listener.accept().await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let signaling = HttpSignaling::new(NETWORK_ID.to_string()).unwrap();
    let connected = tokio::time::timeout(
        Duration::from_secs(20),
        NetherClient::connect_with(signaling, url, ConnectionConfig::default()),
    )
    .await
    .expect("negotiation timed out");

    assert!(
        connected.is_ok(),
        "a client without an identity should connect: {:?}",
        connected.err()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_offer_without_an_identity_is_turned_away() {
    let (url, _listener) = serve(server_config()).await;

    let signaling = HttpSignaling::new(NETWORK_ID.to_string()).unwrap();
    let error = tokio::time::timeout(
        Duration::from_secs(20),
        NetherClient::connect_with(signaling, url, ConnectionConfig::default()),
    )
    .await
    .expect("negotiation timed out");

    let error = match error {
        Ok(_) => panic!("an offer without an identity should be turned away"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("401"), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn connection_trust_does_not_revalidate_http_offers() {
    let config = HttpServerConfig {
        signaler: HttpSignalerConfig {
            answer_timeout: Duration::from_secs(5),
            token_trust: None,
            ..Default::default()
        },
        ..server_config()
    };
    let signaling = HttpSignalingServer::bind("127.0.0.1:0".parse().unwrap(), config)
        .await
        .unwrap();
    let url = format!("http://{}", signaling.local_addr());
    let connection_config = ConnectionConfig {
        token_trust: Some(TokenTrust::Any),
        ..server_connection_config()
    };
    let mut listener = NetherServer::bind_with(signaling, connection_config)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _accepted = listener.accept().await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let signaling = HttpSignaling::new(NETWORK_ID.to_string()).unwrap();
    let connected = tokio::time::timeout(
        Duration::from_secs(20),
        NetherClient::connect_with(signaling, url, ConnectionConfig::default()),
    )
    .await
    .expect("negotiation timed out");

    assert!(
        connected.is_ok(),
        "the signaler is the only place HTTP offers are validated: {:?}",
        connected.err()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_status_endpoint_advertises_the_server_data() {
    let (url, _listener) = serve(server_config()).await;

    let body = http_client()
        .build()
        .unwrap()
        .get(format!("{url}/v1/join"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();

    assert!(body.contains("\"name\":\"test\""), "{body}");
    assert!(body.contains("\"level\":\"world\""), "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_holding_too_many_connections_is_refused() {
    let config = HttpServerConfig {
        signaler: HttpSignalerConfig {
            max_connections_per_address: 1,
            trusted_proxies: IpRangeSet::empty(),
            token_trust: Some(TokenTrust::Any),
            ..Default::default()
        },
        ..server_config()
    };
    let (url, _listener) = serve(config).await;
    let addr = url.trim_start_matches("http://").to_string();

    let held = tokio::net::TcpStream::connect(&addr).await.unwrap();

    let client = http_client().pool_max_idle_per_host(0).build().unwrap();
    let refused = client
        .get(format!("{url}/v1/join"))
        .timeout(Duration::from_secs(5))
        .send()
        .await;

    assert!(refused.is_err(), "{refused:?}");
    drop(held);
}
