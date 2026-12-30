use bytes::{BufMut, BytesMut};
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{self, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

pub const SOCKS_VERSION: u8 = 0x05;
pub const NO_AUTHENTICATION_REQUIRED: u8 = 0x00;
pub const USERNAME_PASSWORD_AUTH: u8 = 0x02;
pub const NO_ACCEPTABLE_METHODS: u8 = 0xFF;
pub const CMD_CONNECT: u8 = 0x01;
pub const RSV: u8 = 0x00;

// Username/Password subnegotiation constants (RFC 1929)
pub const AUTH_SUBNEG_VERSION: u8 = 0x01;
pub const AUTH_STATUS_SUCCESS: u8 = 0x00;
pub const AUTH_STATUS_FAILURE: u8 = 0x01;

// Address Type constants (RFC 1928 Section 5)
pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN_NAME: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;

// Reply Field constants (RFC 1928 Section 6)
pub const REP_SUCCEEDED: u8 = 0x00;
pub const REP_GENERAL_FAILURE: u8 = 0x01;
pub const REP_CONNECTION_NOT_ALLOWED: u8 = 0x02;
pub const REP_NETWORK_UNREACHABLE: u8 = 0x03;
pub const REP_HOST_UNREACHABLE: u8 = 0x04;
pub const REP_CONNECTION_REFUSED: u8 = 0x05;
pub const REP_TTL_EXPIRED: u8 = 0x06;
pub const REP_COMMAND_NOT_SUPPORTED: u8 = 0x07;
pub const REP_ADDRESS_TYPE_NOT_SUPPORTED: u8 = 0x08;

pub const DEFAULT_MAX_CONNECTIONS: usize = 1024;
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
pub const CONNECT_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);
pub const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

const UNSPECIFIED_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

/// Runtime settings for the SOCKS5 proxy server.
#[derive(Debug, Clone)]
pub struct ServerOptions {
    pub creds: Option<Arc<Credentials>>,
    pub max_connections: usize,
    pub handshake_timeout: Duration,
    pub connect_timeout: Duration,
    pub connect_attempt_timeout: Duration,
    pub shutdown_drain_timeout: Duration,
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self {
            creds: None,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            handshake_timeout: HANDSHAKE_TIMEOUT,
            connect_timeout: CONNECT_TIMEOUT,
            connect_attempt_timeout: CONNECT_ATTEMPT_TIMEOUT,
            shutdown_drain_timeout: SHUTDOWN_DRAIN_TIMEOUT,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAddr {
    Ip(IpAddr),
    Domain(String),
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TargetAddr::Ip(IpAddr::V4(ip)) => write!(f, "{ip}"),
            TargetAddr::Ip(IpAddr::V6(ip)) => write!(f, "[{ip}]"),
            TargetAddr::Domain(domain) => write!(f, "{domain}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5Request {
    pub addr: TargetAddr,
    pub port: u16,
}

impl fmt::Display for Socks5Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.addr, self.port)
    }
}

/// Username/password credentials for RFC 1929 (`0x02`) authentication.
#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

impl Credentials {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
        }
    }

    pub fn verify(&self, username: &[u8], password: &[u8]) -> bool {
        let user_ok = ct_eq(self.username.as_bytes(), username);
        let pass_ok = ct_eq(self.password.as_bytes(), password);
        user_ok & pass_ok
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        let ab = a.get(i).copied().unwrap_or(0);
        let bb = b.get(i).copied().unwrap_or(0);
        diff |= (ab ^ bb) as usize;
    }
    diff == 0
}

/// RFC 1929 username/password authentication subnegotiation.
pub async fn authenticate_user_pass<S>(stream: &mut S, creds: &Credentials) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // +----+------+----------+------+----------+
    // |VER | ULEN |  UNAME   | PLEN |  PASSWD  |
    // +----+------+----------+------+----------+
    // | 1  |  1   | 1 to 255 |  1   | 1 to 255 |
    // +----+------+----------+------+----------+
    let mut ver_and_ulen = [0u8; 2];
    stream.read_exact(&mut ver_and_ulen).await?;

    if ver_and_ulen[0] != AUTH_SUBNEG_VERSION {
        let _ = stream
            .write_all(&[AUTH_SUBNEG_VERSION, AUTH_STATUS_FAILURE])
            .await;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Unsupported auth subnegotiation version: {}",
                ver_and_ulen[0]
            ),
        ));
    }

    let ulen = ver_and_ulen[1] as usize;
    if ulen == 0 {
        let _ = stream
            .write_all(&[AUTH_SUBNEG_VERSION, AUTH_STATUS_FAILURE])
            .await;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Empty username in auth request",
        ));
    }

    let mut username = vec![0u8; ulen];
    stream.read_exact(&mut username).await?;

    let mut plen_buf = [0u8; 1];
    stream.read_exact(&mut plen_buf).await?;
    let plen = plen_buf[0] as usize;
    if plen == 0 {
        let _ = stream
            .write_all(&[AUTH_SUBNEG_VERSION, AUTH_STATUS_FAILURE])
            .await;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Empty password in auth request",
        ));
    }

    let mut password = vec![0u8; plen];
    stream.read_exact(&mut password).await?;

    // +----+--------+
    // |VER | STATUS |
    // +----+--------+
    // | 1  |   1    |
    // +----+--------+
    if creds.verify(&username, &password) {
        stream
            .write_all(&[AUTH_SUBNEG_VERSION, AUTH_STATUS_SUCCESS])
            .await?;
        Ok(())
    } else {
        let _ = stream
            .write_all(&[AUTH_SUBNEG_VERSION, AUTH_STATUS_FAILURE])
            .await;
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Invalid username or password",
        ))
    }
}

/// Stage 1: Method Selection (RFC 1928 Section 3) using no authentication (`0x00`).
pub async fn negotiate_auth<S>(stream: &mut S) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    negotiate_auth_with_creds(stream, None).await
}

/// Stage 1: Method Selection (RFC 1928 Section 3) with optional RFC 1929 (`0x02`) auth.
///
/// When `creds` is `Some`, only username/password authentication (`0x02`) is accepted.
/// When `creds` is `None`, only no-authentication (`0x00`) is accepted.
pub async fn negotiate_auth_with_creds<S>(
    stream: &mut S,
    creds: Option<&Credentials>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // +----+----------+----------+
    // |VER | NMETHODS | METHODS  |
    // +----+----------+----------+
    // | 1  |    1     | 1 to 255 |
    // +----+----------+----------+
    let mut handshake_buf = [0u8; 2];
    stream.read_exact(&mut handshake_buf).await?;

    if handshake_buf[0] != SOCKS_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Unsupported SOCKS version: {}", handshake_buf[0]),
        ));
    }

    let nmethods = handshake_buf[1] as usize;
    if nmethods == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "No authentication methods offered",
        ));
    }

    let mut methods_buf = vec![0u8; nmethods];
    stream.read_exact(&mut methods_buf).await?;

    if let Some(expected_creds) = creds {
        if !methods_buf.contains(&USERNAME_PASSWORD_AUTH) {
            let _ = stream
                .write_all(&[SOCKS_VERSION, NO_ACCEPTABLE_METHODS])
                .await;
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Client does not support username/password authentication",
            ));
        }

        stream
            .write_all(&[SOCKS_VERSION, USERNAME_PASSWORD_AUTH])
            .await?;
        authenticate_user_pass(stream, expected_creds).await
    } else {
        if !methods_buf.contains(&NO_AUTHENTICATION_REQUIRED) {
            let _ = stream
                .write_all(&[SOCKS_VERSION, NO_ACCEPTABLE_METHODS])
                .await;
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "No supported authentication method",
            ));
        }

        stream
            .write_all(&[SOCKS_VERSION, NO_AUTHENTICATION_REQUIRED])
            .await?;
        Ok(())
    }
}

/// Stage 2: Connection Request (RFC 1928 Section 4)
pub async fn read_request<S>(stream: &mut S) -> io::Result<Socks5Request>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // +----+-----+-------+------+----------+----------+
    // |VER | CMD |  RSV  | ATYP | DST.ADDR | DST.PORT |
    // +----+-----+-------+------+----------+----------+
    // | 1  |  1  | X'00' |  1   | Variable |    2     |
    // +----+-----+-------+------+----------+----------+
    let mut request_header = [0u8; 4];
    stream.read_exact(&mut request_header).await?;

    if request_header[0] != SOCKS_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Invalid SOCKS version in request: {}", request_header[0]),
        ));
    }

    if request_header[2] != RSV {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Non-zero RSV byte: {}", request_header[2]),
        ));
    }

    if request_header[1] != CMD_CONNECT {
        let _ = send_reply(stream, REP_COMMAND_NOT_SUPPORTED, UNSPECIFIED_ADDR).await;
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("Unsupported command: {}", request_header[1]),
        ));
    }

    let atyp = request_header[3];
    let addr = match atyp {
        ATYP_IPV4 => {
            let mut addr_buf = [0u8; 4];
            stream.read_exact(&mut addr_buf).await?;
            TargetAddr::Ip(IpAddr::V4(Ipv4Addr::from(addr_buf)))
        }
        ATYP_DOMAIN_NAME => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            let len = len_buf[0] as usize;
            if len == 0 {
                let _ = send_reply(stream, REP_GENERAL_FAILURE, UNSPECIFIED_ADDR).await;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Empty domain name",
                ));
            }
            let mut domain_buf = vec![0u8; len];
            stream.read_exact(&mut domain_buf).await?;
            let domain = String::from_utf8(domain_buf).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "Invalid UTF-8 domain name")
            });
            match domain {
                Ok(d) => TargetAddr::Domain(d),
                Err(e) => {
                    let _ = send_reply(stream, REP_GENERAL_FAILURE, UNSPECIFIED_ADDR).await;
                    return Err(e);
                }
            }
        }
        ATYP_IPV6 => {
            let mut addr_buf = [0u8; 16];
            stream.read_exact(&mut addr_buf).await?;
            TargetAddr::Ip(IpAddr::V6(Ipv6Addr::from(addr_buf)))
        }
        _ => {
            let _ = send_reply(stream, REP_ADDRESS_TYPE_NOT_SUPPORTED, UNSPECIFIED_ADDR).await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Unsupported address type: {atyp}"),
            ));
        }
    };

    let mut port_buf = [0u8; 2];
    stream.read_exact(&mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);

    Ok(Socks5Request { addr, port })
}

/// Maps an I/O error to the closest RFC 1928 reply code.
pub fn io_error_to_reply_code(err: &io::Error) -> u8 {
    match err.kind() {
        io::ErrorKind::PermissionDenied => REP_CONNECTION_NOT_ALLOWED,
        io::ErrorKind::NetworkUnreachable => REP_NETWORK_UNREACHABLE,
        io::ErrorKind::HostUnreachable | io::ErrorKind::AddrNotAvailable => REP_HOST_UNREACHABLE,
        io::ErrorKind::ConnectionRefused => REP_CONNECTION_REFUSED,
        io::ErrorKind::TimedOut => REP_TTL_EXPIRED,
        _ => REP_GENERAL_FAILURE,
    }
}

/// Stage 3: Connect to the requested target address using the default per-attempt timeout.
pub async fn connect_target(req: &Socks5Request) -> io::Result<TcpStream> {
    connect_target_with_timeout(req, CONNECT_ATTEMPT_TIMEOUT).await
}

/// Stage 3: Connect to the requested target address, applying `attempt_timeout` to each resolved IP.
pub async fn connect_target_with_timeout(
    req: &Socks5Request,
    attempt_timeout: Duration,
) -> io::Result<TcpStream> {
    match &req.addr {
        TargetAddr::Ip(ip) => {
            let addr = SocketAddr::new(*ip, req.port);
            tokio::time::timeout(attempt_timeout, TcpStream::connect(addr))
                .await
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("Connect attempt to {addr} timed out"),
                    )
                })?
        }
        TargetAddr::Domain(domain) => {
            let addrs = tokio::net::lookup_host((domain.as_str(), req.port))
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::HostUnreachable, e))?;

            let mut last_err = None;
            for addr in addrs {
                match tokio::time::timeout(attempt_timeout, TcpStream::connect(addr)).await {
                    Ok(Ok(stream)) => return Ok(stream),
                    Ok(Err(e)) => last_err = Some(e),
                    Err(_) => {
                        last_err = Some(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("Connect attempt to {addr} timed out"),
                        ));
                    }
                }
            }

            Err(last_err.unwrap_or_else(|| {
                io::Error::new(
                    io::ErrorKind::HostUnreachable,
                    format!("Could not resolve target address: {req}"),
                )
            }))
        }
    }
}

/// Helper function to send a SOCKS5 reply (RFC 1928 Section 6).
pub async fn send_reply<S>(stream: &mut S, rep_code: u8, bind_addr: SocketAddr) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    // +----+-----+-------+------+----------+----------+
    // |VER | REP |  RSV  | ATYP | BND.ADDR | BND.PORT |
    // +----+-----+-------+------+----------+----------+
    // | 1  |  1  | X'00' |  1   | Variable |    2     |
    // +----+-----+-------+------+----------+----------+
    let mut reply = BytesMut::with_capacity(22);
    reply.put_u8(SOCKS_VERSION);
    reply.put_u8(rep_code);
    reply.put_u8(RSV);

    match bind_addr.ip() {
        IpAddr::V4(ipv4) => {
            reply.put_u8(ATYP_IPV4);
            reply.put_slice(&ipv4.octets());
        }
        IpAddr::V6(ipv6) => {
            reply.put_u8(ATYP_IPV6);
            reply.put_slice(&ipv6.octets());
        }
    }
    reply.put_u16(bind_addr.port());

    stream.write_all(&reply).await?;
    Ok(())
}

/// Handles a single SOCKS5 client connection end-to-end with default options.
pub async fn handle_client(client_stream: TcpStream, client_addr: SocketAddr) -> io::Result<()> {
    handle_client_with_options(client_stream, client_addr, &ServerOptions::default()).await
}

/// Handles a single SOCKS5 client connection end-to-end with optional RFC 1929 auth.
pub async fn handle_client_with_auth(
    client_stream: TcpStream,
    client_addr: SocketAddr,
    creds: Option<&Credentials>,
) -> io::Result<()> {
    let options = ServerOptions {
        creds: creds.cloned().map(Arc::new),
        ..ServerOptions::default()
    };
    handle_client_with_options(client_stream, client_addr, &options).await
}

/// Handles a single SOCKS5 client connection end-to-end using the provided [`ServerOptions`].
pub async fn handle_client_with_options(
    mut client_stream: TcpStream,
    client_addr: SocketAddr,
    options: &ServerOptions,
) -> io::Result<()> {
    let _ = client_stream.set_nodelay(true);

    let req = tokio::time::timeout(options.handshake_timeout, async {
        negotiate_auth_with_creds(&mut client_stream, options.creds.as_deref()).await?;
        read_request(&mut client_stream).await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 handshake timed out"))??;

    println!("Client {client_addr} requested connection to {req}");

    let connect_res = tokio::time::timeout(
        options.connect_timeout,
        connect_target_with_timeout(&req, options.connect_attempt_timeout),
    )
    .await;
    let mut target_stream = match connect_res {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            eprintln!("Failed to connect to target {req}: {e}");
            let rep_code = io_error_to_reply_code(&e);
            let _ = send_reply(&mut client_stream, rep_code, UNSPECIFIED_ADDR).await;
            return Err(e);
        }
        Err(_) => {
            let err = io::Error::new(
                io::ErrorKind::TimedOut,
                format!("Connect to {req} timed out"),
            );
            eprintln!("{err}");
            let _ = send_reply(&mut client_stream, REP_TTL_EXPIRED, UNSPECIFIED_ADDR).await;
            return Err(err);
        }
    };

    let _ = target_stream.set_nodelay(true);

    let bind_addr = target_stream.local_addr()?;
    send_reply(&mut client_stream, REP_SUCCEEDED, bind_addr).await?;
    println!("Relaying data between {client_addr} and {req}");

    match io::copy_bidirectional(&mut client_stream, &mut target_stream).await {
        Ok((sent, received)) => {
            println!(
                "Connection closed for {client_addr}. Sent {sent} bytes, received {received} bytes."
            );
        }
        Err(e) => {
            eprintln!("Error during data relay for client {client_addr}: {e}");
        }
    }

    Ok(())
}

/// Runs the SOCKS5 accept loop with default options until `shutdown` resolves.
pub async fn run_server<F>(listener: TcpListener, shutdown: F) -> io::Result<()>
where
    F: Future<Output = ()>,
{
    run_server_with_options(listener, ServerOptions::default(), shutdown).await
}

/// Runs the SOCKS5 accept loop with optional RFC 1929 auth until `shutdown` resolves.
pub async fn run_server_with_auth<F>(
    listener: TcpListener,
    creds: Option<Arc<Credentials>>,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()>,
{
    let options = ServerOptions {
        creds,
        ..ServerOptions::default()
    };
    run_server_with_options(listener, options, shutdown).await
}

/// Runs the SOCKS5 accept loop with configurable connection limit, timeouts, and graceful drain.
pub async fn run_server_with_options<F>(
    listener: TcpListener,
    options: ServerOptions,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()>,
{
    let options = Arc::new(options);
    let max_conns = options.max_connections.max(1);
    let semaphore = Arc::new(Semaphore::new(max_conns));
    let mut tasks = JoinSet::new();

    tokio::pin!(shutdown);

    loop {
        while tasks.try_join_next().is_some() {}

        tokio::select! {
            _ = &mut shutdown => {
                println!("Shutting down.");
                break;
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((client_stream, client_addr)) => {
                        let permit = match semaphore.clone().try_acquire_owned() {
                            Ok(permit) => permit,
                            Err(_) => {
                                eprintln!(
                                    "Max connections ({max_conns}) reached, dropping connection from {client_addr}"
                                );
                                drop(client_stream);
                                continue;
                            }
                        };

                        println!(" -> Accepted connection from: {client_addr}");
                        let task_options = options.clone();
                        tasks.spawn(async move {
                            let _permit = permit;
                            if let Err(e) = handle_client_with_options(
                                client_stream,
                                client_addr,
                                &task_options,
                            )
                            .await
                            {
                                eprintln!("Error handling client {client_addr}: {e}");
                            }
                        });
                    }
                    Err(e) => {
                        eprintln!("Error accepting connection: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }

    if !tasks.is_empty() {
        let active = tasks.len();
        println!(
            "Waiting up to {:?} for {active} active connection(s) to drain...",
            options.shutdown_drain_timeout
        );
        let drain_result = tokio::time::timeout(options.shutdown_drain_timeout, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        if drain_result.is_err() {
            let remaining = tasks.len();
            eprintln!("Drain timeout reached, aborting {remaining} remaining connection(s)");
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn negotiate_auth_accepts_no_auth_single_and_multiple_methods() {
        for methods in [&[0x05, 0x01, 0x00][..], &[0x05, 0x03, 0x02, 0x00, 0x01][..]] {
            let (mut client, mut server) = io::duplex(64);
            client.write_all(methods).await.unwrap();
            client.shutdown().await.unwrap();

            negotiate_auth(&mut server).await.unwrap();

            let mut resp = [0u8; 2];
            client.read_exact(&mut resp).await.unwrap();
            assert_eq!(resp, [SOCKS_VERSION, NO_AUTHENTICATION_REQUIRED]);
        }
    }

    #[tokio::test]
    async fn negotiate_auth_rejects_no_acceptable_methods() {
        let (mut client, mut server) = io::duplex(64);
        client.write_all(&[0x05, 0x02, 0x01, 0x02]).await.unwrap();

        let err = negotiate_auth(&mut server).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);

        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [SOCKS_VERSION, NO_ACCEPTABLE_METHODS]);
    }

    #[tokio::test]
    async fn negotiate_auth_rejects_invalid_version_and_zero_methods() {
        let (mut client, mut server) = io::duplex(64);
        client.write_all(&[0x04, 0x01, 0x00]).await.unwrap();
        let err = negotiate_auth(&mut server).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let (mut client, mut server) = io::duplex(64);
        client.write_all(&[0x05, 0x00]).await.unwrap();
        let err = negotiate_auth(&mut server).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn negotiate_auth_handles_premature_eof() {
        let (client, mut server) = io::duplex(64);
        drop(client);
        let err = negotiate_auth(&mut server).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn read_request_parses_ipv4() {
        let (mut client, mut server) = io::duplex(64);
        client
            .write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x1F, 0x90])
            .await
            .unwrap();

        let req = read_request(&mut server).await.unwrap();
        assert_eq!(
            req,
            Socks5Request {
                addr: TargetAddr::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                port: 8080,
            }
        );
        assert_eq!(req.to_string(), "127.0.0.1:8080");
    }

    #[tokio::test]
    async fn read_request_parses_ipv6() {
        let (mut client, mut server) = io::duplex(64);
        let ipv6 = Ipv6Addr::LOCALHOST;
        let mut msg = vec![0x05, 0x01, 0x00, 0x04];
        msg.extend_from_slice(&ipv6.octets());
        msg.extend_from_slice(&443u16.to_be_bytes());
        client.write_all(&msg).await.unwrap();

        let req = read_request(&mut server).await.unwrap();
        assert_eq!(
            req,
            Socks5Request {
                addr: TargetAddr::Ip(IpAddr::V6(ipv6)),
                port: 443,
            }
        );
        assert_eq!(req.to_string(), "[::1]:443");
    }

    #[tokio::test]
    async fn read_request_parses_domain() {
        let (mut client, mut server) = io::duplex(64);
        let domain = b"example.com";
        let mut msg = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
        msg.extend_from_slice(domain);
        msg.extend_from_slice(&80u16.to_be_bytes());
        client.write_all(&msg).await.unwrap();

        let req = read_request(&mut server).await.unwrap();
        assert_eq!(
            req,
            Socks5Request {
                addr: TargetAddr::Domain("example.com".to_string()),
                port: 80,
            }
        );
        assert_eq!(req.to_string(), "example.com:80");
    }

    #[tokio::test]
    async fn read_request_rejects_invalid_version_and_rsv() {
        let (mut client, mut server) = io::duplex(64);
        client.write_all(&[0x04, 0x01, 0x00, 0x01]).await.unwrap();
        let err = read_request(&mut server).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let (mut client, mut server) = io::duplex(64);
        client.write_all(&[0x05, 0x01, 0x01, 0x01]).await.unwrap();
        let err = read_request(&mut server).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn read_request_sends_command_not_supported_for_non_connect() {
        for cmd in [0x02u8, 0x03u8] {
            let (mut client, mut server) = io::duplex(64);
            client.write_all(&[0x05, cmd, 0x00, 0x01]).await.unwrap();

            let err = read_request(&mut server).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::Unsupported);

            let mut reply = [0u8; 10];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(
                reply,
                [
                    0x05,
                    REP_COMMAND_NOT_SUPPORTED,
                    0x00,
                    0x01,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0
                ]
            );
        }
    }

    #[tokio::test]
    async fn read_request_sends_address_type_not_supported() {
        let (mut client, mut server) = io::duplex(64);
        client.write_all(&[0x05, 0x01, 0x00, 0x02]).await.unwrap();

        let err = read_request(&mut server).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(
            reply,
            [
                0x05,
                REP_ADDRESS_TYPE_NOT_SUPPORTED,
                0x00,
                0x01,
                0,
                0,
                0,
                0,
                0,
                0
            ]
        );
    }

    #[tokio::test]
    async fn read_request_rejects_empty_and_non_utf8_domain() {
        let (mut client, mut server) = io::duplex(64);
        client
            .write_all(&[0x05, 0x01, 0x00, 0x03, 0x00, 0x00, 0x50])
            .await
            .unwrap();
        let err = read_request(&mut server).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], REP_GENERAL_FAILURE);

        let (mut client, mut server) = io::duplex(64);
        client
            .write_all(&[0x05, 0x01, 0x00, 0x03, 0x02, 0xFF, 0xFE, 0x00, 0x50])
            .await
            .unwrap();
        let err = read_request(&mut server).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], REP_GENERAL_FAILURE);
    }

    #[tokio::test]
    async fn send_reply_encodes_ipv4_and_ipv6() {
        let mut buf = Vec::new();
        let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)), 1080);
        send_reply(&mut buf, REP_SUCCEEDED, v4).await.unwrap();
        assert_eq!(
            buf,
            vec![0x05, 0x00, 0x00, 0x01, 192, 168, 1, 2, 0x04, 0x38]
        );

        let mut buf = Vec::new();
        let v6_ip = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
        let v6 = SocketAddr::new(IpAddr::V6(v6_ip), 8443);
        send_reply(&mut buf, REP_SUCCEEDED, v6).await.unwrap();
        let mut expected = vec![0x05, 0x00, 0x00, 0x04];
        expected.extend_from_slice(&v6_ip.octets());
        expected.extend_from_slice(&8443u16.to_be_bytes());
        assert_eq!(buf, expected);
    }

    #[test]
    fn io_error_to_reply_code_maps_all_kinds() {
        assert_eq!(
            io_error_to_reply_code(&io::Error::from(io::ErrorKind::PermissionDenied)),
            REP_CONNECTION_NOT_ALLOWED
        );
        assert_eq!(
            io_error_to_reply_code(&io::Error::from(io::ErrorKind::NetworkUnreachable)),
            REP_NETWORK_UNREACHABLE
        );
        assert_eq!(
            io_error_to_reply_code(&io::Error::from(io::ErrorKind::HostUnreachable)),
            REP_HOST_UNREACHABLE
        );
        assert_eq!(
            io_error_to_reply_code(&io::Error::from(io::ErrorKind::AddrNotAvailable)),
            REP_HOST_UNREACHABLE
        );
        assert_eq!(
            io_error_to_reply_code(&io::Error::from(io::ErrorKind::ConnectionRefused)),
            REP_CONNECTION_REFUSED
        );
        assert_eq!(
            io_error_to_reply_code(&io::Error::from(io::ErrorKind::TimedOut)),
            REP_TTL_EXPIRED
        );
        assert_eq!(
            io_error_to_reply_code(&io::Error::from(io::ErrorKind::Other)),
            REP_GENERAL_FAILURE
        );
    }

    #[test]
    fn credentials_debug_redacts_password() {
        let creds = Credentials::new("alice", "super-secret");
        let debug_str = format!("{creds:?}");
        assert!(debug_str.contains("alice"));
        assert!(!debug_str.contains("super-secret"));
        assert!(debug_str.contains("[REDACTED]"));
    }

    #[test]
    fn credentials_verify_matches_exact_bytes() {
        let creds = Credentials::new("alice", "secret");
        assert!(creds.verify(b"alice", b"secret"));
        assert!(!creds.verify(b"alice", b"secreT"));
        assert!(!creds.verify(b"alice", b"secre"));
        assert!(!creds.verify(b"alice", b"secret2"));
        assert!(!creds.verify(b"bob", b"secret"));
        assert!(!creds.verify(b"alic", b"secret"));
    }

    fn build_auth_packet(ver: u8, user: &[u8], pass: &[u8]) -> Vec<u8> {
        let mut msg = vec![ver, user.len() as u8];
        msg.extend_from_slice(user);
        msg.push(pass.len() as u8);
        msg.extend_from_slice(pass);
        msg
    }

    #[tokio::test]
    async fn negotiate_auth_with_creds_accepts_valid_credentials() {
        let creds = Credentials::new("alice", "secret");
        let (mut client, mut server) = io::duplex(128);

        client
            .write_all(&[
                SOCKS_VERSION,
                0x02,
                NO_AUTHENTICATION_REQUIRED,
                USERNAME_PASSWORD_AUTH,
            ])
            .await
            .unwrap();
        let auth_pkt = build_auth_packet(AUTH_SUBNEG_VERSION, b"alice", b"secret");
        client.write_all(&auth_pkt).await.unwrap();

        negotiate_auth_with_creds(&mut server, Some(&creds))
            .await
            .unwrap();

        let mut method_resp = [0u8; 2];
        client.read_exact(&mut method_resp).await.unwrap();
        assert_eq!(method_resp, [SOCKS_VERSION, USERNAME_PASSWORD_AUTH]);

        let mut auth_resp = [0u8; 2];
        client.read_exact(&mut auth_resp).await.unwrap();
        assert_eq!(auth_resp, [AUTH_SUBNEG_VERSION, AUTH_STATUS_SUCCESS]);
    }

    #[tokio::test]
    async fn negotiate_auth_with_creds_rejects_wrong_password_or_username() {
        let creds = Credentials::new("alice", "secret");
        for (user, pass) in [
            (&b"alice"[..], &b"wrong"[..]),
            (&b"bob"[..], &b"secret"[..]),
        ] {
            let (mut client, mut server) = io::duplex(128);
            client
                .write_all(&[SOCKS_VERSION, 0x01, USERNAME_PASSWORD_AUTH])
                .await
                .unwrap();
            client
                .write_all(&build_auth_packet(AUTH_SUBNEG_VERSION, user, pass))
                .await
                .unwrap();

            let err = negotiate_auth_with_creds(&mut server, Some(&creds))
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

            let mut resp = [0u8; 4];
            client.read_exact(&mut resp).await.unwrap();
            assert_eq!(
                resp,
                [
                    SOCKS_VERSION,
                    USERNAME_PASSWORD_AUTH,
                    AUTH_SUBNEG_VERSION,
                    AUTH_STATUS_FAILURE
                ]
            );
        }
    }

    #[tokio::test]
    async fn negotiate_auth_with_creds_rejects_client_without_user_pass_method() {
        let creds = Credentials::new("alice", "secret");
        let (mut client, mut server) = io::duplex(64);
        client
            .write_all(&[SOCKS_VERSION, 0x01, NO_AUTHENTICATION_REQUIRED])
            .await
            .unwrap();

        let err = negotiate_auth_with_creds(&mut server, Some(&creds))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);

        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [SOCKS_VERSION, NO_ACCEPTABLE_METHODS]);
    }

    #[tokio::test]
    async fn authenticate_user_pass_rejects_invalid_version_and_empty_fields() {
        let creds = Credentials::new("alice", "secret");

        for packet in [
            build_auth_packet(0x02, b"alice", b"secret"),
            build_auth_packet(AUTH_SUBNEG_VERSION, b"", b"secret"),
            build_auth_packet(AUTH_SUBNEG_VERSION, b"alice", b""),
        ] {
            let (mut client, mut server) = io::duplex(64);
            client.write_all(&packet).await.unwrap();

            let err = authenticate_user_pass(&mut server, &creds)
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);

            let mut resp = [0u8; 2];
            client.read_exact(&mut resp).await.unwrap();
            assert_eq!(resp, [AUTH_SUBNEG_VERSION, AUTH_STATUS_FAILURE]);
        }
    }
}
