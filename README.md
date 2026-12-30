# Rock5

A minimal implementation of a [RFC 1928](https://datatracker.ietf.org/doc/html/rfc1928) SOCKS5 proxy in Rust 🦀.

Supports:
- TCP `CONNECT`
- No auth (`0x00`)
- Username/password auth (`0x02`, [RFC 1929](https://datatracker.ietf.org/doc/html/rfc1929))

## Configuration

Rock5 reads an optional INI file from `<config_dir>/rock5/config.ini` (e.g. `~/.config/rock5/config.ini` on Linux, `%APPDATA%\rock5\config.ini` on Windows):

```ini
[config]
host = 0.0.0.0
port = 1080
# Optional: set both to require RFC 1929 username/password authentication (0x02)
# username = alice
# password = secret
# Optional: connection limit and timeouts (defaults shown)
max_connections = 1024
handshake_timeout_secs = 30
connect_timeout_secs = 30
connect_attempt_timeout_secs = 10
shutdown_drain_timeout_secs = 5
```
