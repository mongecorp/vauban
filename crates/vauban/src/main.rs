use std::net::SocketAddr;

use axum::{Router, routing::get};
use clap::Parser;

#[derive(clap::Parser)]
#[command(name = "vauban")]
enum Cmd {
    /// HTTP: registry protocols, verdict API, static UI. N replicas, HPA on network I/O.
    Serve {
        #[arg(long, env = "VAUBAN_LISTEN", default_value = "0.0.0.0:8080")]
        listen: SocketAddr,
    },
    /// Outbox consumer: extraction, verification, matching, finding writes.
    Work,
    /// CronJob: feed sync, garbage collection, retention.
    Maintain,
    /// Helm hook Job: forward-only migrations.
    Migrate,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    match Cmd::parse() {
        Cmd::Serve { listen } => serve(listen).await,
        Cmd::Work => Err("`work` is not implemented yet".into()),
        Cmd::Maintain => Err("`maintain` is not implemented yet".into()),
        Cmd::Migrate => Err("`migrate` is not implemented yet".into()),
    }
}

async fn serve(listen: SocketAddr) -> Result<(), Box<dyn std::error::Error>> {
    let app = Router::new().route("/health", get(|| async { "ok" }));

    let listener = tokio::net::TcpListener::bind(listen).await?;
    println!("vauban serve listening on {}", listener.local_addr()?);

    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;

    Ok(())
}
