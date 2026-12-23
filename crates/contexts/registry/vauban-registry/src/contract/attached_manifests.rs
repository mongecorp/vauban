use std::future::Future;

use vauban_storage::contract::Digest;

use super::PlacementsError;

/// The held manifests that something is attached to an image by: those held as a referrer, or
/// ever pushed under a tag the OCI referrers tag schema names another manifest by.
pub trait AttachedManifests: Send + Sync {
    /// Those among the next `limit` manifests held after `after`, in an order that stays the same
    /// between pages, and the last of the `limit` looked at.
    fn attached_among(
        &self,
        after: Option<&ManifestCursor>,
        limit: usize,
    ) -> impl Future<Output = Result<AttachedPage, PlacementsError>> + Send;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachedPage {
    pub attached: Vec<AttachedManifest>,
    /// Where the next page starts; none when no manifest was held after where this one started.
    pub looked_up_to: Option<ManifestCursor>,
}

/// One manifest attached to an image, as the repository holding it holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachedManifest {
    pub repository: String,
    pub digest: Digest,
    pub media_type: String,
}

/// One held manifest, by the holding repository's id and its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManifestCursor {
    pub repository: uuid::Uuid,
    pub artefact: uuid::Uuid,
}
