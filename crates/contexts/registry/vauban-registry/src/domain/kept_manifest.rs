use time::OffsetDateTime;
use vauban_storage::contract::Digest;

/// A manifest a repository holds, as a promotion copies it into another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptManifest {
    pub media_type: String,
    /// The blobs and manifests it points at, held or not, itself excluded.
    pub references: Vec<Digest>,
    /// The manifests it lists as an index, held or not.
    pub lists: Vec<Digest>,
    /// When its age is counted from: when it was pushed, or first fetched by a remote repository.
    pub aged_from: OffsetDateTime,
}
