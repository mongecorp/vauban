use vauban_storage::contract::Digest;

use super::{RepositoryName, TagName};

/// A manifest whose bytes and referenced blobs are durable, to be recorded under its repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushedManifest {
    pub repository: RepositoryName,
    pub digest: Digest,
    pub media_type: String,
    pub tag: Option<TagName>,
}
