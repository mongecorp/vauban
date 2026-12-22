//! Provenance: what signatures are checked against, what it reacts to, its screens and its upkeep.

use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use sqlx::PgPool;
use vauban_outbox::Worker;
use vauban_provenance::application::check_signatures_again;
use vauban_provenance::infrastructure::http::{RepositoryTrustApi, repository_trust_router};
use vauban_provenance::infrastructure::{
    ArtefactIngestedHandler as ProvenanceRecordingHandler, PostgresProvenance,
    PostgresTrustPolicies, SIGSTORE_PUBLIC_ROOT, SigstoreSignatures, StoredAttestations, TrustRoot,
};
use vauban_registry::contract::ARTEFACT_INGESTED;
use vauban_registry::infrastructure::postgres::PostgresPlacements;

use crate::contexts::Screens;
use crate::contexts::storage::{DurableSettings, DurableStore};

const PROVENANCE: &str = "provenance";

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

pub const SUBSCRIPTION: (&str, &[&str]) = (PROVENANCE, &[ARTEFACT_INGESTED]);

pub fn subscribed(
    worker: Worker,
    pool: &PgPool,
    custody: Arc<DurableStore>,
    signatures: SigstoreSignatures,
) -> Worker {
    worker.subscribe(
        ARTEFACT_INGESTED,
        PROVENANCE,
        ProvenanceRecordingHandler::new(
            StoredAttestations::new(custody, PostgresPlacements::new(pool.clone())),
            PostgresProvenance::new(pool.clone()),
            signatures,
            PostgresPlacements::new(pool.clone()),
        ),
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
}

/// How many refused signatures are read at a time to be checked again.
const SIGNATURES_PER_BATCH: usize = 500;

/// Checks again the signatures refused by a trusted root that did not know their log or authority.
pub async fn check_unknown_signatures_again(
    durable: &DurableSettings,
    signatures: &SigstoreSignatures,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = durable.pool().await?;
    let store = Arc::new(durable.store.clone().store()?);
    let documents = StoredAttestations::new(store, PostgresPlacements::new(pool.clone()));
    let records = PostgresProvenance::new(pool);
    let changed =
        check_signatures_again(&records, &documents, signatures, SIGNATURES_PER_BATCH).await?;
    println!("vauban maintain: judged {changed} signatures anew under this trusted root");
    Ok(())
}
