use rock5::{config, socks5};
use std::sync::Arc;
use std::time::Duration;
use tokio::io;
use tokio::net::TcpListener;

async fn shutdown_signal() {
    if let Err(e) = tokio::signal::ctrl_c().await {
        eprintln!("Failed to listen for Ctrl-C signal: {e}");
    }
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let cfg = config::get_config().map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let listen_addr = cfg.get_host_str();

    let creds = match (cfg.username, cfg.password) {
        (Some(username), Some(password)) => {
            println!(" -> Authentication enabled (RFC 1929 username/password)");
            Some(Arc::new(socks5::Credentials::new(username, password)))
        }
        _ => {
            println!(" -> Authentication disabled (no auth)");
            None
        }
    };

    let options = socks5::ServerOptions {
        creds,
        max_connections: cfg.max_connections,
        handshake_timeout: Duration::from_secs(cfg.handshake_timeout_secs),
        connect_timeout: Duration::from_secs(cfg.connect_timeout_secs),
        connect_attempt_timeout: Duration::from_secs(cfg.connect_attempt_timeout_secs),
        shutdown_drain_timeout: Duration::from_secs(cfg.shutdown_drain_timeout_secs),
    };

    println!(
        " -> Listening on {listen_addr:?} (max_connections={}, handshake_timeout={}s, connect_timeout={}s, connect_attempt_timeout={}s, shutdown_drain_timeout={}s)",
        options.max_connections,
        cfg.handshake_timeout_secs,
        cfg.connect_timeout_secs,
        cfg.connect_attempt_timeout_secs,
        cfg.shutdown_drain_timeout_secs,
    );

    let listener = TcpListener::bind(&listen_addr).await?;
    socks5::run_server_with_options(listener, options, shutdown_signal()).await
}
