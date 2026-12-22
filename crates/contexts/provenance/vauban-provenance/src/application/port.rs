use std::future::Future;

use vauban_registry::contract::{ArtefactIngested, PlacementsError};
use vauban_storage::contract::{Digest, DigestError};

use crate::domain::{LevelsClaim, ProvenanceClaim, TrustPolicy};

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
    #[error("which repositories hold the attestation cannot be read: {0}")]
    Placements(#[from] PlacementsError),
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

/// Each repository's trust policy, one version after another.
pub trait TrustPolicies: Send + Sync {
    /// The policy in force; `TrustPolicy::none` for a repository that declared none.
    fn current(
        &self,
        repository: uuid::Uuid,
    ) -> impl Future<Output = Result<TrustPolicy, TrustPoliciesError>> + Send;

    /// Keeps `policy` as the version after the one in force; superseded if that is not its version.
    fn keep(
        &self,
        policy: &TrustPolicy,
    ) -> impl Future<Output = Result<(), TrustPoliciesError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum TrustPoliciesError {
    #[error("the trust policy changed meanwhile")]
    Superseded,
    #[error("the trust policies are unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// The repositories the registry declared, by name.
pub trait RepositoryAuthorities: Send + Sync {
    /// The declared repository named `name`; none when no repository is declared under it.
    fn authority_named(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<Option<uuid::Uuid>, RepositoriesUnavailable>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the repositories are unavailable: {0}")]
pub struct RepositoriesUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);
