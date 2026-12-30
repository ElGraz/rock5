use rock5::socks5::{
    self, ATYP_DOMAIN_NAME, ATYP_IPV4, ATYP_IPV6, AUTH_STATUS_FAILURE, AUTH_STATUS_SUCCESS,
    AUTH_SUBNEG_VERSION, CMD_CONNECT, Credentials, NO_ACCEPTABLE_METHODS,
    NO_AUTHENTICATION_REQUIRED, REP_CONNECTION_REFUSED, REP_HOST_UNREACHABLE, REP_SUCCEEDED, RSV,
    SOCKS_VERSION, USERNAME_PASSWORD_AUTH,
};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

/// Starts a local SOCKS5 proxy on an ephemeral localhost port.
async fn start_proxy() -> (
    SocketAddr,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<tokio::io::Result<()>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        socks5::run_server(listener, async {
            let _ = rx.await;
        })
        .await
    });
    (addr, tx, handle)
}

/// Starts a local TCP echo server on the given bind address.
async fn start_echo_server(bind_addr: &str) -> tokio::io::Result<SocketAddr> {
    let listener = TcpListener::bind(bind_addr).await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    Ok(addr)
}

async fn socks5_handshake(stream: &mut TcpStream) {
    stream
        .write_all(&[SOCKS_VERSION, 0x01, NO_AUTHENTICATION_REQUIRED])
        .await
        .unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [SOCKS_VERSION, NO_AUTHENTICATION_REQUIRED]);
}

async fn read_socks5_reply(stream: &mut TcpStream) -> (u8, Vec<u8>, u16) {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await.unwrap();
    assert_eq!(header[0], SOCKS_VERSION);
    assert_eq!(header[2], RSV);

    let addr_len = match header[3] {
        ATYP_IPV4 => 4,
        ATYP_IPV6 => 16,
        other => panic!("unexpected reply ATYP: {other}"),
    };
    let mut addr = vec![0u8; addr_len];
    stream.read_exact(&mut addr).await.unwrap();

    let mut port_buf = [0u8; 2];
    stream.read_exact(&mut port_buf).await.unwrap();
    let port = u16::from_be_bytes(port_buf);

    (header[1], addr, port)
}

#[tokio::test]
async fn proxy_relays_ipv4_connection() {
    let (proxy_addr, shutdown_tx, proxy_handle) = start_proxy().await;
    let echo_addr = start_echo_server("127.0.0.1:0").await.unwrap();

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    socks5_handshake(&mut client).await;

    let mut req = vec![SOCKS_VERSION, CMD_CONNECT, RSV, ATYP_IPV4];
    req.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    req.extend_from_slice(&echo_addr.port().to_be_bytes());
    client.write_all(&req).await.unwrap();

    let (rep, _bnd_addr, bnd_port) = read_socks5_reply(&mut client).await;
    assert_eq!(rep, REP_SUCCEEDED);
    assert_ne!(bnd_port, 0);

    let payload = b"hello through rock5 ipv4!";
    client.write_all(payload).await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, payload);

    drop(client);
    let _ = shutdown_tx.send(());
    proxy_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn proxy_relays_domain_connection() {
    let (proxy_addr, shutdown_tx, proxy_handle) = start_proxy().await;
    let echo_addr = start_echo_server("127.0.0.1:0").await.unwrap();

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    socks5_handshake(&mut client).await;

    let domain = b"localhost";
    let mut req = vec![
        SOCKS_VERSION,
        CMD_CONNECT,
        RSV,
        ATYP_DOMAIN_NAME,
        domain.len() as u8,
    ];
    req.extend_from_slice(domain);
    req.extend_from_slice(&echo_addr.port().to_be_bytes());
    client.write_all(&req).await.unwrap();

    let (rep, _bnd_addr, _bnd_port) = read_socks5_reply(&mut client).await;
    assert_eq!(rep, REP_SUCCEEDED);

    let payload = b"hello via domain lookup!";
    client.write_all(payload).await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, payload);

    drop(client);
    let _ = shutdown_tx.send(());
    proxy_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn proxy_relays_ipv6_connection() {
    let echo_addr = match start_echo_server("[::1]:0").await {
        Ok(addr) => addr,
        Err(_) => return, // Skip if IPv6 loopback is disabled in test environment
    };
    let (proxy_addr, shutdown_tx, proxy_handle) = start_proxy().await;

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    socks5_handshake(&mut client).await;

    let mut req = vec![SOCKS_VERSION, CMD_CONNECT, RSV, ATYP_IPV6];
    req.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
    req.extend_from_slice(&echo_addr.port().to_be_bytes());
    client.write_all(&req).await.unwrap();

    let (rep, bnd_addr, bnd_port) = read_socks5_reply(&mut client).await;
    assert_eq!(rep, REP_SUCCEEDED);
    assert_eq!(bnd_addr.len(), 16);
    assert_ne!(bnd_port, 0);

    let payload = b"hello through rock5 ipv6!";
    client.write_all(payload).await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, payload);

    drop(client);
    let _ = shutdown_tx.send(());
    proxy_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn proxy_relays_large_payload_and_concurrent_clients() {
    let (proxy_addr, shutdown_tx, proxy_handle) = start_proxy().await;
    let echo_addr = start_echo_server("127.0.0.1:0").await.unwrap();

    let mut tasks = Vec::new();
    for client_id in 0u8..8 {
        tasks.push(tokio::spawn(async move {
            let mut client = TcpStream::connect(proxy_addr).await.unwrap();
            socks5_handshake(&mut client).await;

            let mut req = vec![SOCKS_VERSION, CMD_CONNECT, RSV, ATYP_IPV4];
            req.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
            req.extend_from_slice(&echo_addr.port().to_be_bytes());
            client.write_all(&req).await.unwrap();

            let (rep, _, _) = read_socks5_reply(&mut client).await;
            assert_eq!(rep, REP_SUCCEEDED);

            let payload: Vec<u8> = (0..65_536)
                .map(|i| (i as u8).wrapping_add(client_id))
                .collect();
            let mut reader_payload = vec![0u8; payload.len()];

            let (mut rd, mut wr) = client.split();
            let write_fut = async {
                wr.write_all(&payload).await.unwrap();
                wr.shutdown().await.unwrap();
            };
            let read_fut = async {
                rd.read_exact(&mut reader_payload).await.unwrap();
            };
            tokio::join!(write_fut, read_fut);

            assert_eq!(reader_payload, payload);
        }));
    }

    for task in tasks {
        task.await.unwrap();
    }

    let _ = shutdown_tx.send(());
    proxy_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn proxy_returns_connection_refused_with_unspecified_bind_addr() {
    let (proxy_addr, shutdown_tx, proxy_handle) = start_proxy().await;

    // Bind and immediately drop a listener to get an unused port that refuses connections.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    socks5_handshake(&mut client).await;

    let mut req = vec![SOCKS_VERSION, CMD_CONNECT, RSV, ATYP_IPV4];
    req.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    req.extend_from_slice(&closed_port.to_be_bytes());
    client.write_all(&req).await.unwrap();

    let (rep, bnd_addr, bnd_port) = read_socks5_reply(&mut client).await;
    assert_eq!(rep, REP_CONNECTION_REFUSED);
    assert_eq!(bnd_addr, vec![0, 0, 0, 0]);
    assert_eq!(bnd_port, 0);

    let _ = shutdown_tx.send(());
    proxy_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn proxy_returns_host_unreachable_on_dns_failure() {
    let (proxy_addr, shutdown_tx, proxy_handle) = start_proxy().await;

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    socks5_handshake(&mut client).await;

    // RFC 2606 guarantees `.invalid` never resolves.
    let domain = b"does-not-exist.invalid";
    let mut req = vec![
        SOCKS_VERSION,
        CMD_CONNECT,
        RSV,
        ATYP_DOMAIN_NAME,
        domain.len() as u8,
    ];
    req.extend_from_slice(domain);
    req.extend_from_slice(&80u16.to_be_bytes());
    client.write_all(&req).await.unwrap();

    let (rep, bnd_addr, bnd_port) = read_socks5_reply(&mut client).await;
    assert_eq!(rep, REP_HOST_UNREACHABLE);
    assert_eq!(bnd_addr, vec![0, 0, 0, 0]);
    assert_eq!(bnd_port, 0);

    let _ = shutdown_tx.send(());
    proxy_handle.await.unwrap().unwrap();
}

async fn start_proxy_with_auth(
    creds: Credentials,
) -> (
    SocketAddr,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<tokio::io::Result<()>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        socks5::run_server_with_auth(listener, Some(Arc::new(creds)), async {
            let _ = rx.await;
        })
        .await
    });
    (addr, tx, handle)
}

#[tokio::test]
async fn proxy_with_user_pass_auth_relays_traffic_and_rejects_bad_auth() {
    let (proxy_addr, shutdown_tx, proxy_handle) =
        start_proxy_with_auth(Credentials::new("alice", "s3cr3t")).await;
    let echo_addr = start_echo_server("127.0.0.1:0").await.unwrap();

    // 1. Client offering only no-auth (0x00) is rejected with 0xFF.
    let mut no_auth_client = TcpStream::connect(proxy_addr).await.unwrap();
    no_auth_client
        .write_all(&[SOCKS_VERSION, 0x01, NO_AUTHENTICATION_REQUIRED])
        .await
        .unwrap();
    let mut resp = [0u8; 2];
    no_auth_client.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [SOCKS_VERSION, NO_ACCEPTABLE_METHODS]);

    // 2. Client with wrong password receives AUTH_STATUS_FAILURE (0x01).
    let mut bad_client = TcpStream::connect(proxy_addr).await.unwrap();
    bad_client
        .write_all(&[SOCKS_VERSION, 0x01, USERNAME_PASSWORD_AUTH])
        .await
        .unwrap();
    bad_client.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [SOCKS_VERSION, USERNAME_PASSWORD_AUTH]);
    let mut bad_auth = vec![AUTH_SUBNEG_VERSION, 5];
    bad_auth.extend_from_slice(b"alice");
    bad_auth.push(5);
    bad_auth.extend_from_slice(b"wrong");
    bad_client.write_all(&bad_auth).await.unwrap();
    bad_client.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [AUTH_SUBNEG_VERSION, AUTH_STATUS_FAILURE]);

    // 3. Client with valid credentials succeeds and relays traffic.
    let mut ok_client = TcpStream::connect(proxy_addr).await.unwrap();
    ok_client
        .write_all(&[
            SOCKS_VERSION,
            0x02,
            NO_AUTHENTICATION_REQUIRED,
            USERNAME_PASSWORD_AUTH,
        ])
        .await
        .unwrap();
    ok_client.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [SOCKS_VERSION, USERNAME_PASSWORD_AUTH]);

    let mut auth = vec![AUTH_SUBNEG_VERSION, 5];
    auth.extend_from_slice(b"alice");
    auth.push(6);
    auth.extend_from_slice(b"s3cr3t");
    ok_client.write_all(&auth).await.unwrap();
    ok_client.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [AUTH_SUBNEG_VERSION, AUTH_STATUS_SUCCESS]);

    let mut req = vec![SOCKS_VERSION, CMD_CONNECT, RSV, ATYP_IPV4];
    req.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    req.extend_from_slice(&echo_addr.port().to_be_bytes());
    ok_client.write_all(&req).await.unwrap();

    let (rep, _bnd_addr, bnd_port) = read_socks5_reply(&mut ok_client).await;
    assert_eq!(rep, REP_SUCCEEDED);
    assert_ne!(bnd_port, 0);

    let payload = b"authenticated echo payload!";
    ok_client.write_all(payload).await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    ok_client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, payload);

    drop(ok_client);
    let _ = shutdown_tx.send(());
    proxy_handle.await.unwrap().unwrap();
}

async fn start_proxy_with_options(
    options: socks5::ServerOptions,
) -> (
    SocketAddr,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<tokio::io::Result<()>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        socks5::run_server_with_options(listener, options, async {
            let _ = rx.await;
        })
        .await
    });
    (addr, tx, handle)
}

#[tokio::test]
async fn proxy_enforces_max_connections_limit() {
    let options = socks5::ServerOptions {
        max_connections: 1,
        ..socks5::ServerOptions::default()
    };
    let (proxy_addr, shutdown_tx, proxy_handle) = start_proxy_with_options(options).await;
    let echo_addr = start_echo_server("127.0.0.1:0").await.unwrap();

    // First client holds the single connection slot.
    let mut client1 = TcpStream::connect(proxy_addr).await.unwrap();
    socks5_handshake(&mut client1).await;
    let mut req = vec![SOCKS_VERSION, CMD_CONNECT, RSV, ATYP_IPV4];
    req.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    req.extend_from_slice(&echo_addr.port().to_be_bytes());
    client1.write_all(&req).await.unwrap();
    let (rep, _, _) = read_socks5_reply(&mut client1).await;
    assert_eq!(rep, REP_SUCCEEDED);

    // Second client should be dropped immediately (EOF or TCP RST if client wrote unread bytes).
    let mut client2 = TcpStream::connect(proxy_addr).await.unwrap();
    client2
        .write_all(&[SOCKS_VERSION, 0x01, NO_AUTHENTICATION_REQUIRED])
        .await
        .unwrap();
    let mut buf = [0u8; 2];
    match client2.read(&mut buf).await {
        Ok(0) => {}
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        other => panic!("expected dropped connection when max_connections=1, got {other:?}"),
    }

    // Releasing the first client frees the slot for a new connection.
    drop(client1);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let mut client3 = TcpStream::connect(proxy_addr).await.unwrap();
    socks5_handshake(&mut client3).await;

    drop(client3);
    let _ = shutdown_tx.send(());
    proxy_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn proxy_enforces_handshake_timeout() {
    let options = socks5::ServerOptions {
        handshake_timeout: std::time::Duration::from_millis(100),
        ..socks5::ServerOptions::default()
    };
    let (proxy_addr, shutdown_tx, proxy_handle) = start_proxy_with_options(options).await;

    // Connect and stay silent; server should close the connection after handshake_timeout.
    let mut idle_client = TcpStream::connect(proxy_addr).await.unwrap();
    let mut buf = [0u8; 1];
    let res = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        idle_client.read(&mut buf),
    )
    .await
    .expect("server did not close idle client in time")
    .unwrap();
    assert_eq!(res, 0);

    let _ = shutdown_tx.send(());
    proxy_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn proxy_drains_active_connection_on_shutdown() {
    let options = socks5::ServerOptions {
        shutdown_drain_timeout: std::time::Duration::from_secs(2),
        ..socks5::ServerOptions::default()
    };
    let (proxy_addr, shutdown_tx, proxy_handle) = start_proxy_with_options(options).await;
    let echo_addr = start_echo_server("127.0.0.1:0").await.unwrap();

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    socks5_handshake(&mut client).await;
    let mut req = vec![SOCKS_VERSION, CMD_CONNECT, RSV, ATYP_IPV4];
    req.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    req.extend_from_slice(&echo_addr.port().to_be_bytes());
    client.write_all(&req).await.unwrap();
    let (rep, _, _) = read_socks5_reply(&mut client).await;
    assert_eq!(rep, REP_SUCCEEDED);

    // Trigger shutdown while the connection is active.
    let _ = shutdown_tx.send(());
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // Active connection should still complete its exchange during drain.
    let payload = b"drained cleanly!";
    client.write_all(payload).await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, payload);

    drop(client);
    proxy_handle.await.unwrap().unwrap();
}
