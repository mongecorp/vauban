use std::future::Future;

use vauban_registry::contract::ArtefactIngested;
use vauban_storage::contract::{Digest, DigestError};

use crate::domain::{LevelsClaim, ProvenanceClaim};

/// Keeps what an ingested attestation claims of its subject's provenance, once however often
/// it is delivered.
pub trait RecordProvenance: Send + Sync {
    fn record(
        &self,
        ingested: &ArtefactIngested,
    ) -> impl Future<Output = Result<(), ProvenanceFailure>> + Send;
}

/// A sigstore bundle pushed as a referrer, and the artefact it is of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachedBundle {
    pub subject: Digest,
    pub content: Vec<u8>,
}

/// Reads a pushed manifest for the attestation it carries.
pub trait Attestations: Send + Sync {
    /// The bundle and subject of a referrer carrying a sigstore bundle, or `None` when the
    /// manifest is anything else.
    fn attached_bundle(
        &self,
        digest: &Digest,
        media_type: &str,
    ) -> impl Future<Output = Result<Option<AttachedBundle>, AttestationError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum AttestationError {
    #[error("the manifest {0} is not in the durable store")]
    Missing(Digest),
    #[error("the manifest {digest} is unreadable: {detail}")]
    Unreadable { digest: Digest, detail: String },
    #[error("the durable store is unavailable: {0}")]
    StoreUnavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// Where claims are kept, with the revision they move.
pub trait ProvenanceRecords: Send + Sync {
    /// All of it in one transaction; a claim already kept from this attestation changes nothing.
    fn keep(
        &self,
        subject: &Digest,
        attestation: &Digest,
        claim: &ProvenanceClaim,
    ) -> impl Future<Output = Result<(), RecordsError>> + Send;

    /// As `keep`, for the levels a verification summary claims.
    fn keep_levels(
        &self,
        subject: &Digest,
        attestation: &Digest,
        claim: &LevelsClaim,
    ) -> impl Future<Output = Result<(), RecordsError>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the provenance records are unavailable: {0}")]
pub struct RecordsError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

#[derive(Debug, thiserror::Error)]
pub enum ProvenanceFailure {
    #[error("not a digest: {0}")]
    Digest(#[from] DigestError),
    #[error(transparent)]
    Attestation(#[from] AttestationError),
    #[error(transparent)]
    Records(#[from] RecordsError),
}

impl ProvenanceFailure {
    /// Retrying cannot help: the event names no digest, or the manifest is unreadable or gone.
    pub fn is_permanent(&self) -> bool {
        matches!(
            self,
            Self::Digest(_)
                | Self::Attestation(
                    AttestationError::Missing(_) | AttestationError::Unreadable { .. }
                )
        )
    }
}
