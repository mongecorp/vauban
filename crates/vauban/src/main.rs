//! The `vauban` binary: its command line, handed to the entry point each command names.

use std::error::Error;
use std::process::ExitCode;

use clap::Parser;

mod admitted_requests;
mod cargo_repositories;
mod connections;
mod contexts;
mod database_pool;
mod dependency_checks;
mod frame;
mod home;
mod maintain;
mod maintain_steps;
mod maven_repositories;
mod migrate;
mod migration_runs;
mod migration_timings;
mod npm_documents_in_turn;
mod npm_repositories;
mod openapi;
mod outbound;
mod overview;
mod reads_in_time;
mod rebuild_room;
mod retried_requests;
mod serve;
mod signed_artefacts;
mod stalled_connections;
mod termination;
mod work;

#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// The version and the commit an image was built for; the crate's version in any other build.
const VERSION: &str = match option_env!("VAUBAN_BUILD") {
    Some(build) if !build.is_empty() => build,
    _ => env!("CARGO_PKG_VERSION"),
};

#[derive(Parser)]
#[command(name = "vauban", version = VERSION)]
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
async fn main() -> ExitCode {
    match run(Cmd::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", failure(error.as_ref()));
            ExitCode::FAILURE
        }
    }
}

async fn run(command: Cmd) -> Result<(), Box<dyn Error>> {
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

/// How a command that failed ends: the error's sentence, then each cause on a line of its own.
fn failure(error: &dyn Error) -> String {
    let mut said = format!("Error: {error}");
    let mut cause = error.source();
    while let Some(source) = cause {
        said.push_str(&format!("\n  Caused by: {source}"));
        cause = source.source();
    }
    said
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
