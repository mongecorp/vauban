use std::future::Future;

use vauban_identity_contract::PrincipalId;
use vauban_storage::contract::Digest;

use crate::domain::{
    HeldManifest, PushedManifest, Referrer, Repository, RepositoryName, RepositoryRules, TagMove,
    TagName,
};

/// Where repositories are kept, found by name.
pub trait Repositories: Send + Sync {
    /// Refuses a repository whose name another already holds.
    fn create(
        &self,
        repository: &Repository,
    ) -> impl Future<Output = Result<(), RepositoriesError>> + Send;

    fn find(
        &self,
        name: &RepositoryName,
    ) -> impl Future<Output = Result<Option<Repository>, RepositoriesError>> + Send;

    /// Every repository with a retention rule.
    fn retained(&self) -> impl Future<Output = Result<Vec<Repository>, RepositoriesError>> + Send;

    /// Replaces the rules of a repository already kept.
    fn set_rules(
        &self,
        name: &RepositoryName,
        rules: RepositoryRules,
    ) -> impl Future<Output = Result<(), RepositoriesError>> + Send;
}

/// Where what the registry refused or removed is accounted for (VFR-6, VFR-23). Accounting
/// never fails the action it accounts for.
pub trait AuditTrail: Send + Sync {
    /// A push tried to move a tag of an immutable repository onto `digest`.
    fn tag_move_refused(
        &self,
        repository: &Repository,
        digest: &Digest,
    ) -> impl Future<Output = ()> + Send;

    fn manifest_deleted(
        &self,
        repository: &Repository,
        digest: &Digest,
    ) -> impl Future<Output = ()> + Send;

    /// Retention removed `digest` from `repository`.
    fn manifest_expired(
        &self,
        repository: &Repository,
        digest: &Digest,
    ) -> impl Future<Output = ()> + Send;
}

/// Whether whoever asks may read a repository: what the registry needs of authorisation, in its
/// own words, bound to `Authorisation` at the composition root.
pub trait ReadAccess: Send + Sync {
    fn to(
        &self,
        reader: PrincipalId,
        repository: &Repository,
    ) -> impl Future<Output = Access> + Send;
}

/// The answer to *may they read it?*
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Granted,
    Refused,
    /// Authorisation could not answer; a pull is served all the same (SAD §4.7).
    Undecidable,
}

#[derive(Debug, thiserror::Error)]
pub enum RepositoriesError {
    #[error("a repository named `{0}` already exists")]
    NameTaken(RepositoryName),
    #[error("the repositories are unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// Where pushed manifests and their tags are recorded.
pub trait Manifests: Send + Sync {
    /// Records the manifest, its tag if it has one, and `artefact.ingested`: all of them or none.
    fn record(
        &self,
        manifest: &PushedManifest,
    ) -> impl Future<Output = Result<(), ManifestsError>> + Send;

    /// Removes the manifest from `repository` with the tags on it; false when it was never there.
    fn delete(
        &self,
        repository: &RepositoryName,
        digest: &Digest,
    ) -> impl Future<Output = Result<bool, ManifestsError>> + Send;

    /// Every manifest the repository holds, as retention weighs it.
    fn held(
        &self,
        repository: &RepositoryName,
    ) -> impl Future<Output = Result<Vec<HeldManifest>, ManifestsError>> + Send;

    /// Bytes the repository holds: its manifests and every blob they reference, each counted once.
    fn usage(
        &self,
        repository: &RepositoryName,
    ) -> impl Future<Output = Result<u64, ManifestsError>> + Send;

    /// Records that a virtual repository served `digest` under `requested` from `source` (SAD T4).
    fn record_resolution(
        &self,
        requested: &RepositoryName,
        digest: &Digest,
        source: &RepositoryName,
    ) -> impl Future<Output = Result<(), ManifestsError>> + Send;

    /// Records that the upstream moved `tag` to `upstream` while `repository` keeps `cached` (SAD T2).
    fn record_divergence(
        &self,
        repository: &RepositoryName,
        tag: &TagName,
        cached: &Digest,
        upstream: &Digest,
    ) -> impl Future<Output = Result<(), ManifestsError>> + Send;

    /// The digest `tag` points at in `repository`, if the tag exists.
    fn tagged(
        &self,
        repository: &RepositoryName,
        tag: &TagName,
    ) -> impl Future<Output = Result<Option<Digest>, ManifestsError>> + Send;

    /// Up to `limit` of the repository's tags in lexical order, starting after `after`.
    fn tags(
        &self,
        repository: &RepositoryName,
        after: Option<&TagName>,
        limit: Option<u32>,
    ) -> impl Future<Output = Result<Vec<TagName>, ManifestsError>> + Send;

    /// Every manifest `tag` has pointed at in `repository`, oldest first.
    fn tag_history(
        &self,
        repository: &RepositoryName,
        tag: &TagName,
    ) -> impl Future<Output = Result<Vec<TagMove>, ManifestsError>> + Send;

    /// What refers to `subject` in `repository`, of `artifact_type` when one is given.
    fn referrers(
        &self,
        repository: &RepositoryName,
        subject: &Digest,
        artifact_type: Option<&str>,
    ) -> impl Future<Output = Result<Vec<Referrer>, ManifestsError>> + Send;

    /// The media type of a manifest pushed to `repository`, if one was.
    fn media_type(
        &self,
        repository: &RepositoryName,
        digest: &Digest,
    ) -> impl Future<Output = Result<Option<String>, ManifestsError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum ManifestsError {
    #[error("the manifest references {0}, which is not held or is being collected")]
    BlobNotHeld(Digest),
    #[error("`{0}` is a tag of an immutable repository, and points at another manifest")]
    TagImmutable(TagName),
    #[error("the manifest would take its repository past its quota")]
    QuotaExceeded,
    #[error("the manifests are unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}
