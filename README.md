# Rock5

A minimal, async [RFC 1928](https://datatracker.ietf.org/doc/html/rfc1928) SOCKS5 proxy in Rust 🦀 built on Tokio.

## Features

- **SOCKS5 `CONNECT` command** (RFC 1928) with IPv4 (`0x01`), domain name (`0x03`), and IPv6 (`0x04`) targets
- **Authentication**:
  - No authentication (`0x00`) by default
  - Username/password authentication (`0x02`, [RFC 1929](https://datatracker.ietf.org/doc/html/rfc1929)) with constant-time credential verification when configured
- **Protocol handling**: standard RFC 1928 reply codes (`0x00`–`0x08`), strict domain validation, and direct IP connections (no unnecessary DNS lookup for literal addresses)
- **Resilient outbound connections**: multi-IP DNS fallback with configurable per-attempt and overall connect timeouts
- **Operational safeguards**:
  - Configurable maximum concurrent connection limit (excess connections are dropped immediately)
  - Configurable handshake timeout
  - `TCP_NODELAY` enabled on client and target sockets
  - Graceful Ctrl-C shutdown with configurable active connection drain timeout
  - Non-fatal accept error handling with backoff
- **Configuration validation**: rejects invalid ports, partial/overlong credentials, and zero/invalid limits or timeouts; fails loudly on invalid config files instead of falling back to unauthenticated defaults

## Configuration

Rock5 reads an optional INI file from `<config_dir>/rock5/config.ini` (e.g. `~/.config/rock5/config.ini` on Linux, `%APPDATA%\rock5\config.ini` on Windows):

```ini
[config]
host = 0.0.0.0
port = 1080
# Optional: set both to require RFC 1929 username/password authentication (0x02)
# username = alice
# password = secret
# Optional: connection limit and timeouts (defaults shown; must be > 0)
max_connections = 1024
handshake_timeout_secs = 30
connect_timeout_secs = 30
connect_attempt_timeout_secs = 10
shutdown_drain_timeout_secs = 5
```

If no config file exists, Rock5 starts with the defaults shown above. Bare IPv6 bind hosts (e.g. `::1`) are bracketed automatically.

## Running & Testing

```bash
cargo run --release
cargo test --all-targets
```
