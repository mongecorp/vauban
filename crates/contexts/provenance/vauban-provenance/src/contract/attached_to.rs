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

    /// Those of `manifests` read as attached to an image, each before that image.
    fn attached_among(
        &self,
        manifests: &[Digest],
    ) -> impl Future<Output = Result<Vec<(Digest, Digest)>, ReadModelError>> + Send;
}

/// How far reading the signatures and attestations held is.
pub trait AttachmentsReading: Send + Sync {
    /// Whether one of `manifests` is yet to be read; one whose reading was given up on is not.
    fn is_any_unread(
        &self,
        manifests: &[Digest],
    ) -> impl Future<Output = Result<bool, ReadModelError>> + Send;
}
