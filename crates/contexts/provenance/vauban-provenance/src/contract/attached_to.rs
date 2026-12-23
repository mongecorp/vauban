use std::future::Future;

use vauban_storage::contract::Digest;

use super::ReadModelError;

/// What a manifest is attached to, as provenance read what it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttachedTo {
    /// It holds only signatures or attestations, each about this image.
    Image(Digest),
    /// Provenance has not handled its ingestion yet.
    NotReadYet,
    Nothing,
}

/// The signatures and attestations pushed as manifests of their own, by what they hold.
pub trait ProvenanceAttachments: Send + Sync {
    fn attached_to(
        &self,
        manifest: &Digest,
    ) -> impl Future<Output = Result<AttachedTo, ReadModelError>> + Send;
}
