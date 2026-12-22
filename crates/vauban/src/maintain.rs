//! `vauban maintain`: each context's upkeep in turn, or the repository declaration alone.

use std::time::Duration;

use sqlx::postgres::PgPoolOptions;
use vauban_identity::infrastructure::audit::PostgresAudit;
use vauban_registry::domain::declarations;

use crate::contexts::identity::{AuditSettings, LifetimeSettings, TotpSettings};
use crate::contexts::intel::AdvisorySettings;
use crate::contexts::provenance::SignatureSettings;
use crate::contexts::storage::DurableSettings;
use crate::contexts::{identity, intel, policy, provenance, registry, storage};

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
    /// Apply the repository declaration and exit, without the housekeeping: what a deployment
    /// runs once, so serve need not.
    #[arg(long)]
    apply_declaration: bool,
    /// The OCI repositories to declare, as serve's `VAUBAN_REPOSITORIES` reads them.
    #[arg(long, env = "VAUBAN_REPOSITORIES", value_delimiter = ',')]
    repositories: Vec<String>,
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
        ..
    } = settings;
    let signatures = signatures.checks()?;
    identity::upkeep::keep_audit_partitions(&audit).await?;
    identity::upkeep::tidy_sign_in(&durable, &lifetime).await?;
    identity::upkeep::reseal_totp(&durable, &totp).await?;
    registry::upkeep::apply_repository_retention(&durable, &audit).await?;
    policy::upkeep::lapse_expired_waivers(&durable, &audit).await?;
    policy::upkeep::forget_old_unevaluated_pulls(&durable).await?;
    storage::forget_old_read_cache_signals(&durable).await?;
    policy::upkeep::forget_old_policy_previews(&durable).await?;
    intel::rebuild_findings_when_asked(&durable, &audit).await?;
    registry::upkeep::compose_uncomposed_package_versions(&durable).await?;
    registry::upkeep::compose_uncomposed_images(&durable).await?;
    registry::upkeep::publish_what_versions_are_held_as_once(&durable).await?;
    provenance::check_unknown_signatures_again(&durable, &signatures).await?;
    registry::upkeep::raise_low_blob_counts(&durable).await?;
    let grace = Duration::from_secs(gc_grace_seconds);
    let collected = registry::upkeep::collect_unreferenced_blobs(&durable, grace).await;
    let synced = intel::sync_advisory_feeds(&durable, &advisories).await;
    collected.and(synced)
}

async fn declare(settings: &Settings) -> Result<(), Box<dyn std::error::Error>> {
    let declared = declarations(&settings.repositories).map_err(|error| error.to_string())?;
    let pool = settings.durable.pool().await?;
    let audit = PostgresAudit::new(
        PgPoolOptions::new()
            .connect(&settings.audit.audit_database_url)
            .await?,
    );
    registry::declaration::apply_repository_declaration(&pool, &audit, &declared).await
}
