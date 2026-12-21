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
}

/// What a repository keeps of a version it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptVersion {
    pub version: String,
    pub tarball: Digest,
    pub integrity: String,
    pub metadata: Value,
    pub published_at: OffsetDateTime,
    /// The message the version is deprecated with; none while it is not.
    pub deprecated: Option<String>,
}
