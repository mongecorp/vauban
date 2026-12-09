use time::OffsetDateTime;
use vauban_storage::contract::Digest;

/// A manifest a repository holds, as a promotion copies it into another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptManifest {
    pub media_type: String,
    /// The blobs and manifests it points at, itself excluded.
    pub references: Vec<Digest>,
    pub pushed_at: OffsetDateTime,
}
