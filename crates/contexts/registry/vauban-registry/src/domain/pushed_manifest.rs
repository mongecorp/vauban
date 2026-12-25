use vauban_identity_contract::PrincipalId;
use vauban_storage::contract::Digest;

use super::{Referrer, RepositoryName, TagName};

/// The size registries commonly accept for one manifest, pushed or pulled through.
pub const LARGEST_MANIFEST: usize = 4 * 1024 * 1024;

/// A manifest whose bytes and referenced blobs are durable, to be recorded under its repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushedManifest {
    pub repository: RepositoryName,
    pub digest: Digest,
    pub media_type: String,
    pub tag: Option<TagName>,
    /// The digest this manifest refers to, and how it is listed among that subject's referrers.
    pub subject: Option<(Digest, Referrer)>,
    /// The blobs and manifests it points at and its repository holds, each counted once while it
    /// is kept.
    pub references: Vec<Digest>,
    /// The manifests it lists as an index, held or not.
    pub lists: Vec<Digest>,
    /// Whether its upstream could not be asked for all that is attached to it.
    pub has_attachments_to_ask: bool,
    /// Whether it was pulled through from an upstream.
    pub is_pulled_through: bool,
    /// Whose push it is: the principal a request acted as, or Vauban itself pulling through.
    pub pushed_by: PrincipalId,
}
