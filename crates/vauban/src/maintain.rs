//! `vauban maintain`: a run of its steps, or the repository declaration alone.

use std::time::Duration;

use sqlx::postgres::PgPoolOptions;
use vauban_identity::infrastructure::audit::PostgresAudit;
use vauban_registry::domain::declarations;

use crate::connections;
use crate::contexts::identity::{AuditSettings, LifetimeSettings, TotpSettings};
use crate::contexts::intel::AdvisorySettings;
use crate::contexts::provenance::SignatureSettings;
use crate::contexts::registry;
use crate::contexts::storage::{DatabaseStorage, DurableSettings};
use crate::maintain_steps::Upkeep;

#[derive(clap::Args)]
pub struct Settings {
    #[command(flatten)]
    durable: DurableSettings,
    /// How long a blob stays unreferenced before collection may take it.
    #[arg(long, env = "VAUBAN_GC_GRACE_SECONDS", default_value_t = 24 * 60 * 60)]
    gc_grace_seconds: u64,
    #[command(flatten)]
    signatures: SignatureSettings,
    #[command(flatten)]
    audit: AuditSettings,
    #[command(flatten)]
    lifetime: LifetimeSettings,
    #[command(flatten)]
    totp: TotpSettings,
    #[command(flatten)]
    advisories: AdvisorySettings,
    #[command(flatten)]
    storage: DatabaseStorage,
    /// Apply the repository declaration and exit, without the housekeeping: what a deployment
    /// runs once, so serve need not.
    #[arg(long)]
    apply_declaration: bool,
    /// The OCI repositories to declare, as serve's `VAUBAN_REPOSITORIES` reads them.
    #[arg(long, env = "VAUBAN_REPOSITORIES", value_delimiter = ',')]
    repositories: Vec<String>,
    /// The access declaration, as serve's `VAUBAN_ACCESS_FILE` names it.
    #[arg(long, env = "VAUBAN_ACCESS_FILE")]
    access_file: Option<std::path::PathBuf>,
    /// Where the Secrets service accounts take their tokens from are mounted, as serve's
    /// `VAUBAN_PULL_SECRETS` names it.
    #[arg(long, env = "VAUBAN_PULL_SECRETS")]
    pull_secrets: Option<std::path::PathBuf>,
}

pub async fn maintain(settings: Settings) -> Result<(), Box<dyn std::error::Error>> {
    if settings.apply_declaration {
        return declare(&settings).await;
    }
    let Settings {
        durable,
        gc_grace_seconds,
        signatures,
        audit,
        lifetime,
        totp,
        advisories,
        storage,
        ..
    } = settings;
    let upkeep = Upkeep {
        durable,
        audit,
        lifetime,
        totp,
        signatures: signatures.checks()?,
        advisories,
        gc_grace: Duration::from_secs(gc_grace_seconds),
        database_storage: storage.database_storage_bytes,
    };
    upkeep.run().await
}

async fn declare(settings: &Settings) -> Result<(), Box<dyn std::error::Error>> {
    let declared = declarations(&settings.repositories).map_err(|error| error.to_string())?;
    let access = registry::declaration::access_in(settings.access_file.as_deref())?;
    let pool = settings.durable.task_pool().await?;
    let audit = PostgresAudit::new(
        PgPoolOptions::new()
            .max_connections(connections::TASK_AUDIT)
            .connect(&settings.audit.audit_database_url)
            .await?,
    );
    let secrets = settings.pull_secrets.as_deref();
    let not_taken = registry::declaration::apply_repository_declaration(
        &pool, &audit, &declared, &access, secrets,
    )
    .await?;
    if not_taken.is_empty() {
        return Ok(());
    }
    Err(not_taken.join("; ").into())
}
