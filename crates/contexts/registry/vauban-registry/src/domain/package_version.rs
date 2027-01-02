use bytes::Bytes;
use serde_json::Value;
use time::OffsetDateTime;
use vauban_identity_contract::PrincipalId;
use vauban_storage::contract::Digest;

use super::RepositoryName;

/// A version of a package an ecosystem publishes as one tarball, as its client sent it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedVersion {
    pub package: String,
    pub version: String,
    pub tarball: Vec<u8>,
    /// The tarball's integrity, exactly as the client wrote it.
    pub integrity: String,
    pub metadata: Value,
    /// The tags the publication points at this version, `latest` for a plain npm publish.
    pub tags: Vec<String>,
}

/// A published version as a repository holds it, its tarball by digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldVersion {
    pub repository: RepositoryName,
    pub package: String,
    pub version: String,
    pub tarball: Digest,
    pub integrity: String,
    pub metadata: Value,
    pub published_by: PrincipalId,
    pub tags: Vec<String>,
    /// When its upstream says it was published; none for one published here, now.
    pub published_at: Option<OffsetDateTime>,
}

/// What a repository keeps of a version it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptVersion {
    pub version: String,
    pub tarball: Digest,
    pub integrity: String,
    /// The version's document, in JSON.
    pub metadata: Bytes,
    pub published_at: OffsetDateTime,
    /// The message the version is deprecated with; none while it is not.
    pub deprecated: Option<String>,
}

/// A version a repository lists: one it holds, or one its upstream lists that it does not hold
/// yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedVersion {
    pub version: String,
    pub integrity: String,
    /// The version's document, in JSON.
    pub metadata: Bytes,
    pub published_at: OffsetDateTime,
    /// The message the version is deprecated with; none while it is not.
    pub deprecated: Option<String>,
}

impl From<KeptVersion> for ListedVersion {
    fn from(kept: KeptVersion) -> Self {
        Self {
            version: kept.version,
            integrity: kept.integrity,
            metadata: kept.metadata,
            published_at: kept.published_at,
            deprecated: kept.deprecated,
        }
    }
}
