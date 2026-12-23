//! The `vauban` binary: its command line, handed to the entry point each command names.

use clap::Parser;

mod contexts;
mod database_pool;
mod frame;
mod home;
mod long_reads;
mod maintain;
mod maintain_steps;
mod maven_repositories;
mod migrate;
mod migration_runs;
mod migration_timings;
mod npm_repositories;
mod openapi;
mod outbound;
mod overview;
mod rebuild_room;
mod serve;
mod signed_artefacts;
mod stalled_connections;
mod termination;
mod work;

#[derive(Parser)]
#[command(name = "vauban", version)]
enum Cmd {
    /// HTTP: registry protocols and the APIs. N replicas, HPA on network I/O.
    Serve(Box<serve::Settings>),
    /// Outbox consumer: extraction, verification, matching, finding writes.
    Work(Box<work::Settings>),
    /// CronJob: feed sync, garbage collection, retention.
    Maintain(Box<maintain::Settings>),
    /// Helm hook Job: a preflight naming every unmet prerequisite, then forward-only migrations.
    Migrate(migrate::Settings),
    /// Write the OpenAPI document to stdout.
    DumpOpenapi,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let command = Cmd::parse();
    let _telemetry = match service_of(&command) {
        Some(service) => Some(vauban_telemetry::install(service)?),
        None => None,
    };
    match command {
        Cmd::Serve(settings) => serve::serve(*settings).await,
        Cmd::Work(settings) => work::work(*settings).await,
        Cmd::Maintain(settings) => maintain::maintain(*settings).await,
        Cmd::Migrate(settings) => migrate::migrate(settings).await,
        Cmd::DumpOpenapi => openapi::dump_openapi(),
    }
}

/// The name a process's spans are exported under; none for a command whose stdout is its answer.
fn service_of(command: &Cmd) -> Option<&'static str> {
    match command {
        Cmd::Serve(_) => Some("vauban-serve"),
        Cmd::Work(_) => Some("vauban-work"),
        Cmd::Maintain(_) => Some("vauban-maintain"),
        Cmd::Migrate(_) => Some("vauban-migrate"),
        Cmd::DumpOpenapi => None,
    }
}
