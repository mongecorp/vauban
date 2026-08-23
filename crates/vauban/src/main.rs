use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use axum::Router;
use clap::Parser;
use sqlx::postgres::PgPoolOptions;

#[derive(clap::Parser)]
#[command(name = "vauban", version)]
enum Cmd {
    /// HTTP: registry protocols, verdict API, static UI. N replicas, HPA on network I/O.
    Serve {
        #[arg(long, env = "VAUBAN_LISTEN", default_value = "0.0.0.0:8080")]
        listen: SocketAddr,
        /// The built SPA bundle. Absent in development, always present in the image.
        #[arg(long, env = "VAUBAN_STATIC_DIR")]
        static_dir: Option<PathBuf>,
    },
    /// Outbox consumer: extraction, verification, matching, finding writes.
    Work,
    /// CronJob: feed sync, garbage collection, retention.
    Maintain,
    /// Helm hook Job: forward-only migrations.
    Migrate {
        /// Connect as the migration role — the only one holding DDL.
        #[arg(long, env = "VAUBAN_MIGRATION_DATABASE_URL")]
        database_url: String,
    },
    /// Write the OpenAPI document to stdout.
    DumpOpenapi,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    match Cmd::parse() {
        Cmd::Serve { listen, static_dir } => serve(listen, static_dir.as_deref()).await,
        Cmd::Work => Err("`work` is not implemented yet".into()),
        Cmd::Maintain => Err("`maintain` is not implemented yet".into()),
        Cmd::Migrate { database_url } => migrate(&database_url).await,
        Cmd::DumpOpenapi => dump_openapi(),
    }
}

async fn serve(
    listen: SocketAddr,
    static_dir: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let app: Router = vauban_api::router_with_ui(static_dir);

    let listener = tokio::net::TcpListener::bind(listen).await?;
    println!("vauban serve listening on {}", listener.local_addr()?);

    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;

    Ok(())
}

async fn migrate(database_url: &str) -> Result<(), Box<dyn std::error::Error>> {
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(database_url)
        .await?;

    sqlx::migrate!("../../migrations").run(&pool).await?;
    println!("vauban migrate: schema up to date");

    Ok(())
}

fn dump_openapi() -> Result<(), Box<dyn std::error::Error>> {
    println!("{}", vauban_api::openapi().to_pretty_json()?);
    Ok(())
}
