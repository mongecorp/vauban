use vauban_identity_contract::PrincipalId;
use vauban_storage::contract::Digest;

use super::{Referrer, RepositoryName, TagName};

/// A manifest whose bytes and referenced blobs are durable, to be recorded under its repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushedManifest {
    pub repository: RepositoryName,
    pub digest: Digest,
    pub media_type: String,
    pub tag: Option<TagName>,
    /// The digest this manifest refers to, and how it is listed among that subject's referrers.
    pub subject: Option<(Digest, Referrer)>,
    /// The blobs and manifests it points at, each counted once while it is kept.
    pub references: Vec<Digest>,
    /// Whose push it is: the principal a request acted as, or Vauban itself pulling through.
    pub pushed_by: PrincipalId,
}
