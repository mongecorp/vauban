use std::future::Future;

use vauban_identity_contract::Caller;
use vauban_storage::contract::Digest;

/// Where a caller chooses the repository to promote an artefact into, from where it reads it.
pub const PROMOTION_TARGETS: &str = "/api/artefacts/{digest}/promotion-targets";

/// Whether a caller may promote an artefact anywhere.
pub trait PromotionTargets: Send + Sync {
    /// Whether the caller may promote `digest`, read in `source`, into at least one released
    /// repository.
    fn has_target(
        &self,
        caller: &Caller,
        digest: &Digest,
        source: &str,
    ) -> impl Future<Output = Result<bool, PromotionTargetsError>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("where an artefact may be promoted cannot be read: {0}")]
pub struct PromotionTargetsError(#[source] pub Box<dyn std::error::Error + Send + Sync>);
