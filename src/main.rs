use rock5::{config, socks5};
use std::sync::Arc;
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

    println!(" -> Listening on {listen_addr:?}");

    let listener = TcpListener::bind(&listen_addr).await?;
    socks5::run_server_with_auth(listener, creds, shutdown_signal()).await
}
