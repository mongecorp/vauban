//! What `maintain` does for the registry, and for the blobs it references.

use std::time::Duration;

use sqlx::postgres::PgPoolOptions;
use time::OffsetDateTime;
use vauban_composition::infrastructure::PostgresCompositionRecords;
use vauban_identity::application::LocalAuthorisation;
use vauban_identity::infrastructure::audit::PostgresAudit;
use vauban_identity::infrastructure::postgres::PostgresGrants;
use vauban_registry::application::port::{RefusalsMet, RemovedFetches};
use vauban_registry::application::{
    apply_retention, expire_idle_uploads, forget_artifacts_upstreams_lack,
    ingest_uncomposed_images, ingest_uncomposed_maven_files, ingest_uncomposed_package_versions,
    publish_what_versions_are_held_as,
};
use vauban_registry::contract::ReferencedBlobs;
use vauban_registry::infrastructure::audit_trail::AuditedTrail;
use vauban_registry::infrastructure::postgres::{
    PostgresManifests, PostgresMavenFiles, PostgresPackageVersions, PostgresReferencedBlobs,
    PostgresRefusalsMet, PostgresRemoteMavenVersions, PostgresRepositories,
};
use vauban_storage::application::port::{BlobReferences, BlobReferencesError};
use vauban_storage::contract::Digest;
use vauban_storage::domain::collect_garbage;
use vauban_storage::infrastructure::blob_ledger::PostgresBlobLedger;

use crate::connections;
use crate::contexts::identity::AuditSettings;
use crate::contexts::storage::DurableSettings;

/// The registry's references, as collection asks for them before it deletes.
struct RegistryReferences(pub PostgresReferencedBlobs);

impl BlobReferences for RegistryReferences {
    async fn holders(&self, digest: &Digest) -> Result<Vec<String>, BlobReferencesError> {
        let holders = self.0.holders(digest).await;
        holders.map_err(|error| BlobReferencesError(Box::new(error)))
    }
}

/// Raises the blob counts lower than what references them, before collection goes by them.
async fn raise_low_blob_counts(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let references = PostgresReferencedBlobs::new(durable.task_pool().await?);
    let raised = references.raise_low_counts().await?;
    println!("vauban maintain: corrected {} blob counts", raised.len());
    for digest in raised {
        println!("vauban maintain: {digest} was counted lower than it is referenced");
    }
    Ok(())
}

/// Cancels the uploads left idle, then one garbage collection; any failure fails the run, so
/// the CronJob's failure pages.
pub async fn maintain(
    durable: &DurableSettings,
    grace: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = durable.task_pool().await?;
    let store = durable.store.clone().store()?;
    let sweep = expire_idle_uploads(&PostgresManifests::new(pool.clone()), &store).await?;
    println!(
        "vauban maintain: cancelled {} idle uploads",
        sweep.cancelled.len()
    );
    for (upload, reason) in &sweep.failures {
        eprintln!("vauban maintain: could not cancel the idle upload {upload}: {reason}");
    }
    let ledger = PostgresBlobLedger::new(pool.clone());
    let references = RegistryReferences(PostgresReferencedBlobs::new(pool));
    let collection = collect_garbage(&ledger, &references, &store, grace).await;
    println!(
        "vauban maintain: collected {} blobs",
        collection.collected.len()
    );
    if collection.failures.is_empty() && sweep.failures.is_empty() {
        return Ok(());
    }
    for (digest, reason) in &collection.failures {
        let blob = digest
            .as_ref()
            .map_or_else(|| "the candidates".to_owned(), ToString::to_string);
        eprintln!("vauban maintain: could not collect {blob}: {reason}");
    }
    Err(format!(
        "{} garbage collection steps and {} idle upload cancellations failed",
        collection.failures.len(),
        sweep.failures.len()
    )
    .into())
}

/// One garbage collection, once the counts it goes by are corrected: without that, none.
pub async fn collect_unreferenced_blobs(
    durable: &DurableSettings,
    grace: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    raise_low_blob_counts(durable).await?;
    maintain(durable, grace).await
}

/// Expires what each repository's retention rules no longer keep; collection reclaims the bytes.
pub async fn apply_repository_retention(
    durable: &DurableSettings,
    audit: &AuditSettings,
    grace: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = durable.task_pool().await?;
    let audit_pool = PgPoolOptions::new()
        .max_connections(connections::TASK_AUDIT)
        .connect(&audit.audit_database_url)
        .await?;
    let trail = AuditedTrail::new(
        LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
        PostgresAudit::new(audit_pool),
    );
    let expired = apply_retention(
        &PostgresRepositories::new(pool.clone()),
        &PostgresManifests::new(pool),
        &trail,
        grace,
    )
    .await?;
    println!("vauban maintain: expired {} manifests", expired.len());
    Ok(())
}

/// Forgets the refusals readers met before the audit record kept begins, so that meeting one again
/// is recorded again; nothing is forgotten where the audit record is kept whole.
pub async fn forget_refusals_met_past_retention(
    durable: &DurableSettings,
    audit: &AuditSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let Some(months) = audit.audit_retention_months else {
        return Ok(());
    };
    let forgotten = PostgresRefusalsMet::new(durable.task_pool().await?)
        .forget_met_past_retention(months)
        .await?;
    println!("vauban maintain: forgot {forgotten} refusals met past retention");
    Ok(())
}

/// How many held npm versions, and how many images, one maintain run ingests again, so a backlog
/// drains over runs.
const UNCOMPOSED_PER_RUN: usize = 500;

/// Ingests again the npm versions held whose tarball has no composition: those published before
/// composition read them, or acknowledged uncomposed by a worker of an earlier release.
pub async fn compose_uncomposed_package_versions(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = durable.task_pool().await?;
    let ingested = ingest_uncomposed_package_versions(
        &PostgresPackageVersions::new(pool.clone()),
        &PostgresCompositionRecords::new(pool),
        UNCOMPOSED_PER_RUN,
    )
    .await?;
    println!("vauban maintain: ingested {ingested} npm versions again for composition");
    Ok(())
}

/// Ingests again the image manifests held that have no composition: those pushed before
/// composition read an image whatever its config declares.
pub async fn compose_uncomposed_images(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = durable.task_pool().await?;
    let ingested = ingest_uncomposed_images(
        &PostgresManifests::new(pool.clone()),
        &PostgresCompositionRecords::new(pool),
        UNCOMPOSED_PER_RUN,
    )
    .await?;
    println!("vauban maintain: ingested {ingested} images again for composition");
    Ok(())
}

/// Ingests again the Maven main archives held that have no composition: those deployed before
/// composition read a war, an ear or an aar.
pub async fn compose_uncomposed_maven_files(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = durable.task_pool().await?;
    let ingested = ingest_uncomposed_maven_files(
        &PostgresMavenFiles::new(pool.clone()),
        &PostgresCompositionRecords::new(pool),
        UNCOMPOSED_PER_RUN,
    )
    .await?;
    println!("vauban maintain: ingested {ingested} Maven releases again for composition");
    Ok(())
}

/// Forgets the artifacts a remote Maven repository's upstream listed no version of, once that read
/// is older than the bound.
pub async fn forget_maven_artifacts_upstreams_lack(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let kept = PostgresRemoteMavenVersions::new(durable.task_pool().await?);
    let forgotten = forget_artifacts_upstreams_lack(&kept).await?;
    println!("vauban maintain: forgot {forgotten} Maven artifacts upstreams do not have");
    Ok(())
}

/// How long when a remote repository first fetched an image is kept once the image is removed.
const REMOVED_FETCHES_KEPT: time::Duration = time::Duration::days(365);

/// Forgets when images removed more than [`REMOVED_FETCHES_KEPT`] ago were first fetched.
pub async fn forget_old_removed_fetches(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    PostgresManifests::new(durable.task_pool().await?)
        .forget_removed_before(OffsetDateTime::now_utc() - REMOVED_FETCHES_KEPT)
        .await?;
    Ok(())
}

/// How many versions one transaction publishes what they are held as of.
const HELD_AS_PER_BATCH: u64 = 500;

/// Publishes, once, the package each npm version held is held as, so composition adds it to bytes
/// composed before their ingestion named it.
pub async fn publish_what_versions_are_held_as_once(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let versions = PostgresPackageVersions::new(durable.task_pool().await?);
    let published =
        publish_what_versions_are_held_as(&versions, HELD_AS_PER_BATCH, OffsetDateTime::now_utc())
            .await?;
    println!("vauban maintain: published what {published} npm versions are held as");
    Ok(())
}
