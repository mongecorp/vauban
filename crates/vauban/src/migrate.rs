//! `vauban migrate`: a preflight naming every unmet prerequisite, then forward-only migrations.

use std::num::NonZeroU64;
use std::time::{Duration, Instant};

use sqlx::postgres::PgPoolOptions;
use vauban_preflight::{Gap, REQUIRED_ROLES, Unmet, database_gaps};
use vauban_storage::infrastructure::s3::Unreachable;

use crate::contexts::storage::{DatabaseStorage, StoreSettings};
use crate::{connections, migration_runs, migration_timings};

#[derive(clap::Args)]
pub struct Settings {
    /// Connect as the migration role — the only one holding DDL.
    #[arg(long, env = "VAUBAN_MIGRATION_DATABASE_URL", hide_env_values = true)]
    database_url: String,
    #[command(flatten)]
    store: StoreSettings,
    #[command(flatten)]
    storage: DatabaseStorage,
    /// Seconds the run may be kept waiting in all by transactions open on the tables it alters, a
    /// database backup's for instance, before it fails.
    #[arg(long, env = "VAUBAN_MIGRATION_PATIENCE_SECONDS", default_value_t = 40)]
    patience_seconds: u64,
}

pub async fn migrate(settings: Settings) -> Result<(), Box<dyn std::error::Error>> {
    let pool = PgPoolOptions::new()
        .max_connections(connections::MIGRATE)
        .connect(&settings.database_url)
        .await?;
    let mut connection = pool.acquire().await?;
    let mut gaps = database_gaps(
        &mut connection,
        REQUIRED_ROLES,
        settings.storage.database_storage_bytes.map(NonZeroU64::get),
    )
    .await?;
    gaps.extend(store_gap(settings.store).await);
    if !gaps.is_empty() {
        eprint!("vauban migrate: {}", Unmet(gaps));
        return Err("the install's prerequisites are not met; nothing was migrated".into());
    }

    migration_runs::wait_for_the_others(&mut connection).await?;
    let clearing = migration_runs::clearing_unfinished_indexes(&mut connection).await?;
    if !clearing.is_empty() {
        return Err(format!(
            "an index was left unfinished, so nothing was migrated; as vauban_migration, run \
             `{}`, then migrate again",
            clearing.join("; ")
        )
        .into());
    }
    let before = migration_timings::applied_versions(&mut connection).await?;
    let started = Instant::now();
    let mut migrations = sqlx::migrate!("../../migrations");
    let newer = migration_runs::accept_newer(&mut migrations, &before);
    if newer > 0 {
        println!(
            "vauban migrate: the schema is a later release's, migrations this one does not know: \
             {newer}; one release back is supported, further back means restoring a backup"
        );
    }
    let patience = Duration::from_secs(settings.patience_seconds);
    migration_runs::migrate(&mut connection, &migrations, &before, patience)
        .await
        .map_err(|error| error.to_string())?;
    let applied = migration_timings::applied_since(&mut connection, &before).await?;
    for line in migration_timings::report(&applied, started.elapsed()) {
        println!("{line}");
    }

    Ok(())
}

/// The durable store's gap, when one is named: a setting left unset, the bucket, or the endpoint.
async fn store_gap(store: StoreSettings) -> Option<Gap> {
    if !store.is_named() {
        return None;
    }
    let bucket = store.s3_bucket.clone().unwrap_or_default();
    let reached = match store.store() {
        Ok(store) => store.reach().await,
        Err(unset) => {
            return Some(Gap {
                prerequisite: "the durable store's settings".to_owned(),
                remedy: unset,
            });
        }
    };
    match reached {
        Ok(()) => None,
        Err(Unreachable::BucketMissing) => Some(Gap {
            prerequisite: format!("the durable store's bucket {bucket}"),
            remedy: format!("create {bucket}, or name an existing bucket in VAUBAN_S3_BUCKET"),
        }),
        Err(Unreachable::Unavailable(reason)) => Some(Gap {
            prerequisite: "a reachable durable store".to_owned(),
            remedy: reason.to_string(),
        }),
    }
}
