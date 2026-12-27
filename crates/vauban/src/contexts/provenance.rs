//! Provenance: what signatures are checked against, what it reacts to, its screens and its upkeep.

use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use sqlx::PgPool;
use time::OffsetDateTime;
use vauban_outbox::Worker;
use vauban_provenance::application::{
    ProvenanceRecording, check_provenances_again, check_signatures_again,
    check_unchecked_with_keys, read_attached_before, rewrite_kept_keys, tell_apart_key_bundles,
};
use vauban_provenance::contract::{KEY_CHECKS_PAGE, REPOSITORY_TRUST_CHANGED};
use vauban_provenance::infrastructure::http::{
    ArtefactSignaturesApi, RepositoryTrustApi, artefact_signatures_router, repository_trust_router,
};
use vauban_provenance::infrastructure::{
    ArtefactIngestedHandler as ProvenanceRecordingHandler, KeyChecks, KeyChecksPageHandler,
    PROVENANCE, PostgresProvenance, PostgresTrustPolicies, SIGSTORE_PUBLIC_ROOT,
    SigstoreSignatures, StoredAttestations, TrustChangedKeyChecksHandler, TrustRoot,
    http as provenance_http,
};
use vauban_registry::contract::ARTEFACT_INGESTED;
use vauban_registry::infrastructure::postgres::PostgresPlacements;

use crate::contexts::Screens;
use crate::contexts::storage::{DurableSettings, DurableStore};

/// What signatures are checked against.
#[derive(clap::Args)]
pub struct SignatureSettings {
    /// A Sigstore `trusted_root.json` used in place of the one built in.
    #[arg(long, env = "VAUBAN_TRUSTED_ROOT")]
    trusted_root: Option<PathBuf>,
}

impl SignatureSettings {
    pub fn checks(&self) -> Result<SigstoreSignatures, String> {
        let Some(path) = &self.trusted_root else {
            let built_in = TrustRoot::from_json(SIGSTORE_PUBLIC_ROOT);
            return built_in
                .map(SigstoreSignatures::new)
                .map_err(|error| error.to_string());
        };
        let refused = |reason: String| format!("VAUBAN_TRUSTED_ROOT {}: {reason}", path.display());
        let json = std::fs::read(path).map_err(|error| refused(error.to_string()))?;
        TrustRoot::from_json(&json)
            .map(SigstoreSignatures::new)
            .map_err(|error| refused(error.to_string()))
    }
}

pub const SUBSCRIPTION: (&str, &[&str]) = (
    PROVENANCE,
    &[ARTEFACT_INGESTED, KEY_CHECKS_PAGE, REPOSITORY_TRUST_CHANGED],
);

pub fn subscribed(
    worker: Worker,
    pool: &PgPool,
    custody: &Arc<DurableStore>,
    signatures: SigstoreSignatures,
) -> Worker {
    worker
        .subscribe(
            ARTEFACT_INGESTED,
            PROVENANCE,
            ProvenanceRecordingHandler::new(
                StoredAttestations::new(custody.clone(), PostgresPlacements::new(pool.clone())),
                PostgresProvenance::new(pool.clone()),
                signatures.clone(),
                PostgresPlacements::new(pool.clone()),
            ),
        )
        .subscribe(
            REPOSITORY_TRUST_CHANGED,
            PROVENANCE,
            TrustChangedKeyChecksHandler(key_checks(custody, pool, signatures.clone())),
        )
        .subscribe(
            KEY_CHECKS_PAGE,
            PROVENANCE,
            KeyChecksPageHandler(key_checks(custody, pool, signatures)),
        )
}

type KeyChecking = KeyChecks<
    PostgresProvenance,
    StoredAttestations<DurableStore, PostgresPlacements>,
    SigstoreSignatures,
>;

/// What checks signatures made with a key against the keys in force, a page at a time.
fn key_checks(
    custody: &Arc<DurableStore>,
    pool: &PgPool,
    signatures: SigstoreSignatures,
) -> KeyChecking {
    KeyChecks::new(
        PostgresProvenance::new(pool.clone()),
        StoredAttestations::new(custody.clone(), PostgresPlacements::new(pool.clone())),
        signatures,
    )
}

pub fn screens(screens: &Screens) -> Router {
    repository_trust_router(RepositoryTrustApi::new(
        PostgresTrustPolicies::new(screens.pool.clone()),
        screens.directory(),
        screens.authorisation(),
        screens.audit.clone(),
        screens.caller(),
    ))
    .merge(provenance_http::artefact_provenance_router(
        provenance_http::ArtefactProvenanceApi::new(
            screens.placements_through(&screens.reads),
            PostgresProvenance::new(screens.reads.clone()),
            screens.caller(),
        ),
    ))
    .merge(artefact_signatures_router(ArtefactSignaturesApi::new(
        screens.placements_through(&screens.reads),
        PostgresProvenance::new(screens.reads.clone()),
        PostgresTrustPolicies::new(screens.reads.clone()),
        screens.caller(),
    )))
}

/// How many refused signatures, or provenances, are read at a time to be checked again.
const SIGNATURES_PER_BATCH: usize = 500;

/// Checks again the signatures and provenances refused by a trusted root that did not know their
/// log or authority.
pub async fn check_unknown_signatures_again(
    durable: &DurableSettings,
    signatures: &SigstoreSignatures,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = durable.task_pool().await?;
    let store = Arc::new(durable.store.clone().store()?);
    let documents = StoredAttestations::new(store, PostgresPlacements::new(pool.clone()));
    let records = PostgresProvenance::new(pool);
    let changed =
        check_signatures_again(&records, &documents, signatures, SIGNATURES_PER_BATCH).await?;
    println!("vauban maintain: judged {changed} signatures anew under this trusted root");
    let changed =
        check_provenances_again(&records, &documents, signatures, SIGNATURES_PER_BATCH).await?;
    println!("vauban maintain: judged {changed} provenances anew under this trusted root");
    Ok(())
}

/// How many held manifests are looked at a time for what is attached to images.
const ATTACHED_PER_BATCH: usize = 500;

/// Reads the signatures and attestations held before Vauban read them on their push, against
/// the trusted root `maintain` checks signatures against.
pub async fn read_what_was_attached_before(
    durable: &DurableSettings,
    signatures: SigstoreSignatures,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = durable.task_pool().await?;
    let recording = ProvenanceRecording::new(
        StoredAttestations::new(
            Arc::new(durable.store.clone().store()?),
            PostgresPlacements::new(pool.clone()),
        ),
        PostgresProvenance::new(pool.clone()),
        signatures,
        PostgresPlacements::new(pool.clone()),
    );
    let read = read_attached_before(
        &PostgresPlacements::new(pool.clone()),
        &recording,
        &PostgresProvenance::new(pool),
        ATTACHED_PER_BATCH,
        OffsetDateTime::now_utc(),
    )
    .await?;
    println!("vauban maintain: read {read} manifests attached to images before");
    Ok(())
}

/// How many versions of the trusts kept are rewritten at a time.
const TRUSTS_PER_BATCH: usize = 500;

/// Rewrites the keys each trust kept before a declaration kept the public key alone.
pub async fn rewrite_trusted_keys_kept_before(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let kept = PostgresTrustPolicies::new(durable.task_pool().await?);
    let rewritten = rewrite_kept_keys(&kept, TRUSTS_PER_BATCH).await?;
    println!("vauban maintain: rewrote the keys of {rewritten} versions of a trust kept before");
    Ok(())
}

/// How many signatures made with a key are looked at a time.
const KEY_SIGNATURES_PER_BATCH: usize = 500;

/// Tells apart the bundles made with a key kept before as refused for another reason.
pub async fn tell_apart_key_bundles_kept_before(
    durable: &DurableSettings,
    signatures: &SigstoreSignatures,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = durable.task_pool().await?;
    let store = Arc::new(durable.store.clone().store()?);
    let documents = StoredAttestations::new(store, PostgresPlacements::new(pool.clone()));
    let records = PostgresProvenance::new(pool);
    let now = OffsetDateTime::now_utc();
    let run = tell_apart_key_bundles(
        &records,
        &documents,
        signatures,
        KEY_SIGNATURES_PER_BATCH,
        now,
    )
    .await?;
    println!(
        "vauban maintain: told apart {} bundles made with a key kept before; {} the store could not serve left to the next run",
        run.told_apart, run.left
    );
    Ok(())
}

/// Checks every signature made with a key against each key in force it was not checked against.
pub async fn check_key_signatures_left(
    durable: &DurableSettings,
    signatures: &SigstoreSignatures,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = durable.task_pool().await?;
    let store = Arc::new(durable.store.clone().store()?);
    let documents = StoredAttestations::new(store, PostgresPlacements::new(pool.clone()));
    let records = PostgresProvenance::new(pool);
    let swept =
        check_unchecked_with_keys(&records, &documents, signatures, KEY_SIGNATURES_PER_BATCH)
            .await?;
    println!(
        "vauban maintain: checked {} signatures made with a key against the keys in force; {} left to the next run",
        swept.checked, swept.failed
    );
    Ok(())
}
