use bytes::{BufMut, BytesMut};
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{self, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub const SOCKS_VERSION: u8 = 0x05;
pub const NO_AUTHENTICATION_REQUIRED: u8 = 0x00;
pub const NO_ACCEPTABLE_METHODS: u8 = 0xFF;
pub const CMD_CONNECT: u8 = 0x01;
pub const RSV: u8 = 0x00;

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

pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

const UNSPECIFIED_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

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

/// Stage 1: Method Selection (RFC 1928 Section 3)
pub async fn negotiate_auth<S>(stream: &mut S) -> io::Result<()>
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

    if !methods_buf.contains(&NO_AUTHENTICATION_REQUIRED) {
        stream
            .write_all(&[SOCKS_VERSION, NO_ACCEPTABLE_METHODS])
            .await?;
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
        send_reply(stream, REP_COMMAND_NOT_SUPPORTED, UNSPECIFIED_ADDR).await?;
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
                send_reply(stream, REP_GENERAL_FAILURE, UNSPECIFIED_ADDR).await?;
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
                    send_reply(stream, REP_GENERAL_FAILURE, UNSPECIFIED_ADDR).await?;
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
            send_reply(stream, REP_ADDRESS_TYPE_NOT_SUPPORTED, UNSPECIFIED_ADDR).await?;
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

/// Stage 3: Connect to the requested target address, trying all resolved IPs for domain names.
pub async fn connect_target(req: &Socks5Request) -> io::Result<TcpStream> {
    match &req.addr {
        TargetAddr::Ip(ip) => TcpStream::connect(SocketAddr::new(*ip, req.port)).await,
        TargetAddr::Domain(domain) => {
            let addrs = tokio::net::lookup_host((domain.as_str(), req.port))
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::HostUnreachable, e))?;

            let mut last_err = None;
            for addr in addrs {
                match TcpStream::connect(addr).await {
                    Ok(stream) => return Ok(stream),
                    Err(e) => last_err = Some(e),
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

/// Handles a single SOCKS5 client connection end-to-end.
pub async fn handle_client(
    mut client_stream: TcpStream,
    client_addr: SocketAddr,
) -> io::Result<()> {
    let req = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        negotiate_auth(&mut client_stream).await?;
        read_request(&mut client_stream).await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 handshake timed out"))??;

    println!("Client {client_addr} requested connection to {req}");

    let connect_res = tokio::time::timeout(CONNECT_TIMEOUT, connect_target(&req)).await;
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

/// Runs the SOCKS5 accept loop until the `shutdown` future resolves.
pub async fn run_server<F>(listener: TcpListener, shutdown: F) -> io::Result<()>
where
    F: Future<Output = ()>,
{
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                println!("Shutting down.");
                return Ok(());
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((client_stream, client_addr)) => {
                        println!(" -> Accepted connection from: {client_addr}");
                        tokio::spawn(async move {
                            if let Err(e) = handle_client(client_stream, client_addr).await {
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
}
