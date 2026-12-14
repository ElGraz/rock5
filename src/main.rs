use rock5::{config, socks5};
use tokio::io;
use tokio::net::TcpListener;

async fn shutdown_signal() {
    if let Err(e) = tokio::signal::ctrl_c().await {
        eprintln!("Failed to listen for Ctrl-C signal: {e}");
    }
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let cfg = config::get_config();
    let listen_addr = cfg.get_host_str();
    println!(" -> Listening on {listen_addr:?}");

    let listener = TcpListener::bind(&listen_addr).await?;
    socks5::run_server(listener, shutdown_signal()).await
}
