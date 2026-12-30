use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::time::Duration;

use bytes::Bytes;
use futures_util::future::BoxFuture;
use time::OffsetDateTime;
use vauban_ecosystem::contract::CrateName;
use vauban_ecosystem::contract::Ecosystem;
use vauban_identity_contract::{Action, Caller, PrincipalId};
use vauban_memory_budget::{MIB, ShareRefused};
use vauban_policy_contract::DenialReference;
use vauban_storage::contract::{Blob, Digest, UploadId};

use crate::contract::{ArtefactIngested, Placement, PlacementsError};
use crate::domain::{
    ArtifactVersions, HeldManifest, HeldMavenFile, HeldSnapshotFile, HeldVersion, KeptManifest,
    KeptMavenFile, KeptVersion, ListedCrate, ListedVersions, MavenCoordinates, MavenPlugin,
    PromotedImage, PushedManifest, Referrer, Repository, RepositoryId, RepositoryName,
    RepositoryRules, TagMove, TagName, Unjudgeable, Upstream, UpstreamOutcome, UpstreamPackument,
    UpstreamStanding,
};

/// Turns at applying the repository declaration: a start applies it whole, alone.
pub trait DeclarationTurns: Send + Sync {
    /// Held until dropped; another start waits for it.
    type Turn: Send;

    fn exclusive(&self) -> impl Future<Output = Result<Self::Turn, RepositoriesError>> + Send;
}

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

    /// Every repository a retention rule applies to, under it: its own, or that of the declared one
    /// it was reached below.
    fn retained(&self) -> impl Future<Output = Result<Vec<Repository>, RepositoriesError>> + Send;

    /// Replaces the rules of a repository already kept.
    fn set_rules(
        &self,
        name: &RepositoryName,
        rules: RepositoryRules,
    ) -> impl Future<Output = Result<(), RepositoriesError>> + Send;

    /// Every declared repository, by name; none reached below another.
    fn listed(&self) -> impl Future<Output = Result<Vec<Repository>, RepositoriesError>> + Send;

    /// Records what asking the remote's upstream came to, writing only when that changes.
    fn record_upstream(
        &self,
        authority: RepositoryId,
        outcome: UpstreamOutcome,
    ) -> impl Future<Output = Result<(), RepositoriesError>> + Send;

    /// Whether the remote's upstream answered when last asked, and since when.
    fn upstream_standing(
        &self,
        authority: RepositoryId,
    ) -> impl Future<Output = Result<UpstreamStanding, RepositoriesError>> + Send;

    /// The standing of every declared remote's upstream, by the remote.
    fn upstream_standings(
        &self,
    ) -> impl Future<Output = Result<HashMap<RepositoryId, UpstreamStanding>, RepositoriesError>> + Send;

    /// Makes a repository already kept enforce policy on every pull.
    fn enable_enforcement(
        &self,
        name: &RepositoryName,
    ) -> impl Future<Output = Result<(), RepositoriesError>> + Send;

    /// Makes a repository already kept stop enforcing policy.
    fn disable_enforcement(
        &self,
        name: &RepositoryName,
    ) -> impl Future<Output = Result<(), RepositoriesError>> + Send;

    /// Makes a repository already kept read-only, as it is, no longer declared.
    fn retire(
        &self,
        name: &RepositoryName,
    ) -> impl Future<Output = Result<(), RepositoriesError>> + Send;

    /// Returns a retired repository to service, declared again.
    fn unretire(
        &self,
        name: &RepositoryName,
    ) -> impl Future<Output = Result<(), RepositoriesError>> + Send;

    /// Makes a repository reached below a declared one answer to a declaration of its own, in
    /// service and enforcing policy as that one does; any other is left as it is.
    fn declare_itself(
        &self,
        name: &RepositoryName,
    ) -> impl Future<Output = Result<(), RepositoriesError>> + Send;

    /// Points a remote repository already kept at another upstream.
    fn set_upstream(
        &self,
        name: &RepositoryName,
        upstream: &Upstream,
    ) -> impl Future<Output = Result<(), RepositoriesError>> + Send;

    /// Makes a virtual repository already kept resolve through other members, in this order.
    fn set_members(
        &self,
        name: &RepositoryName,
        members: &[RepositoryName],
    ) -> impl Future<Output = Result<(), RepositoriesError>> + Send;
}

/// Where artefacts are held, whoever asks: read only through [`crate::contract::ArtefactPlacements`].
pub trait Placements: Send + Sync {
    fn of(
        &self,
        digest: &Digest,
    ) -> impl Future<Output = Result<Vec<Placement>, PlacementsError>> + Send;

    /// Where a Maven release that holds only its pom is held, by that pom's `digest`.
    fn placed_by_pom(
        &self,
        digest: &Digest,
    ) -> impl Future<Output = Result<Vec<Placement>, PlacementsError>> + Send;

    /// The authority of `repository` and the digest `tag` points at in it, if the tag exists.
    fn tagged(
        &self,
        repository: &str,
        tag: &str,
    ) -> impl Future<Output = Result<Option<(uuid::Uuid, Digest)>, PlacementsError>> + Send;

    /// A page of what is held under `authorities`, newest push first, narrowed by `query`; what
    /// is attached to an artefact is left out.
    fn listed(
        &self,
        authorities: &[uuid::Uuid],
        query: &ArtefactQuery,
        after: Option<&ListCursor>,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<ListedPlacement>, PlacementsError>> + Send;
}

/// What a list of artefacts is narrowed to; nothing narrows it by default.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArtefactQuery {
    /// Part of a repository's name, a tag or a digest.
    pub text: Option<String>,
    pub repository: Option<String>,
    pub ecosystem: Option<Ecosystem>,
}

/// An artefact held in one repository, as a list shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedPlacement {
    pub digest: Digest,
    pub ecosystem: Ecosystem,
    pub placement: Placement,
    /// What the artefact refers to, where it is a referrer in its repository.
    pub referred: Option<Referred>,
}

/// The subject a referrer is about, how its repository tags it, and the type of artefact the
/// referrer says it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Referred {
    pub subject: Digest,
    pub subject_tags: Vec<String>,
    /// Whether the referrer's repository holds its subject, whose page can then be opened.
    pub is_subject_held: bool,
    pub artifact_type: Option<String>,
}

/// Which listed artefacts carry a signature that verifies.
pub trait SignedArtefacts: Send + Sync {
    /// One answer per placement, in the order asked: whether its artefact carries a signature that
    /// verifies, keyless whoever signed it, or with a key the trust of its repository declares.
    fn signed_among(
        &self,
        listed: &[ListedPlacement],
    ) -> impl Future<Output = Result<Vec<bool>, SignaturesUnavailable>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the signatures cannot be read: {0}")]
pub struct SignaturesUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// Where the next page of a list starts: just after this placement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListCursor {
    pub pushed_at: OffsetDateTime,
    pub repository: String,
    pub digest: String,
}

impl ListCursor {
    pub fn after(listed: &ListedPlacement) -> Self {
        Self {
            pushed_at: listed.placement.pushed_at,
            repository: listed.placement.repository.clone(),
            digest: listed.digest.to_string(),
        }
    }
}

/// Which repositories a caller may read: the authorities to list, and whether one may be shown.
pub trait RepositoryReading: Send + Sync {
    fn readable(
        &self,
        caller: &Caller,
    ) -> impl Future<Output = Result<Vec<RepositoryId>, ReadingError>> + Send;

    fn may_read(
        &self,
        caller: &Caller,
        authority: RepositoryId,
    ) -> impl Future<Output = Result<bool, ReadingError>> + Send;
}

/// Whether a caller may set the policy a repository enforces.
pub trait PolicySetting: Send + Sync {
    fn may_set_policy(
        &self,
        caller: &Caller,
        authority: RepositoryId,
    ) -> impl Future<Output = Result<bool, ReadingError>> + Send;
}

/// Whether a caller may write into a repository, decided before its body is read.
pub trait Writing: Send + Sync {
    fn may_write(
        &self,
        caller: &Caller,
        authority: RepositoryId,
    ) -> impl Future<Output = Result<bool, ReadingError>> + Send;
}

/// Whether a caller may promote an artefact into a repository.
pub trait Promoting: Send + Sync {
    fn may_promote(
        &self,
        caller: &Caller,
        authority: RepositoryId,
    ) -> impl Future<Output = Result<bool, ReadingError>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("which repositories the caller may read could not be told: {0}")]
pub struct ReadingError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// The bytes a repository holds, and those reached below it, counted against its quota.
pub trait RepositoryUsage: Send + Sync {
    fn usage(
        &self,
        repository: &RepositoryName,
    ) -> impl Future<Output = Result<u64, UsageError>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("a repository's usage is unavailable: {0}")]
pub struct UsageError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// Where what the registry refused or removed is accounted for. Accounting
/// never fails the action it accounts for.
pub trait AuditTrail: Send + Sync {
    /// `actor`'s push tried to move `tag` of an immutable repository onto `digest`.
    fn tag_move_refused(
        &self,
        actor: &Caller,
        repository: &Repository,
        digest: &Digest,
        tag: &str,
    ) -> impl Future<Output = ()> + Send;

    fn manifest_deleted(
        &self,
        actor: &Caller,
        repository: &Repository,
        digest: &Digest,
    ) -> impl Future<Output = ()> + Send;

    /// `tag` of the remote `repository` moved onto `digest`, as its upstream had.
    fn tag_followed_upstream(
        &self,
        repository: &Repository,
        tag: &TagName,
        digest: &Digest,
    ) -> impl Future<Output = ()> + Send;

    /// Retention removed `digest` from `repository`.
    fn manifest_expired(
        &self,
        repository: &Repository,
        digest: &Digest,
    ) -> impl Future<Output = ()> + Send;

    /// `actor` promoted `digest` into `target`.
    fn promoted(
        &self,
        actor: &Caller,
        target: &Repository,
        digest: &Digest,
    ) -> impl Future<Output = ()> + Send;

    /// Policy refused `actor`'s promotion of `digest` into `target`.
    fn promotion_refused(
        &self,
        actor: &Caller,
        target: &Repository,
        digest: &Digest,
    ) -> impl Future<Output = ()> + Send;
    /// Policy refused `reader` the pull of `digest` from `repository` by `refusal`; answers whether
    /// that was recorded.
    fn pull_refused(
        &self,
        reader: &Caller,
        repository: &Repository,
        digest: &Digest,
        refusal: &DenialReference,
    ) -> impl Future<Output = bool> + Send;
    /// `actor` made `repository` enforce policy.
    fn enforcement_enabled(
        &self,
        actor: &Caller,
        repository: &Repository,
    ) -> impl Future<Output = ()> + Send;

    /// `actor` made `repository` stop enforcing policy.
    fn enforcement_disabled(
        &self,
        actor: &Caller,
        repository: &Repository,
    ) -> impl Future<Output = ()> + Send;

    /// `repository`'s declaration made it enforce policy, or stop.
    fn enforcement_declared(
        &self,
        repository: &Repository,
        is_enforced: bool,
    ) -> impl Future<Output = ()> + Send;

    /// `repository`, reached below a declared one, was declared itself.
    fn declared_itself(&self, repository: &Repository) -> impl Future<Output = ()> + Send;

    /// `repository` left the declaration and was retired, or came back to it.
    fn retirement_declared(
        &self,
        repository: &Repository,
        is_retired: bool,
    ) -> impl Future<Output = ()> + Send;

    /// `actor` tried to publish again a version of `package` already kept, whose tarball is `tarball`.
    fn package_republish_refused(
        &self,
        actor: &Caller,
        repository: &Repository,
        package: &str,
        tarball: &Digest,
    ) -> impl Future<Output = ()> + Send;

    /// `actor` pointed `package`'s `tag` at the version whose tarball is `tarball`.
    fn package_tag_set(
        &self,
        actor: &Caller,
        repository: &Repository,
        package: &str,
        tag: &str,
        tarball: &Digest,
    ) -> impl Future<Output = ()> + Send;

    /// `actor` removed `package`'s `tag` from the version whose tarball is `tarball`.
    fn package_tag_removed(
        &self,
        actor: &Caller,
        repository: &Repository,
        package: &str,
        tag: &str,
        tarball: &Digest,
    ) -> impl Future<Output = ()> + Send;

    /// `actor` deprecated `package` at `version`, whose tarball is `tarball`.
    fn package_deprecated(
        &self,
        actor: &Caller,
        repository: &Repository,
        package: &str,
        version: &str,
        tarball: &Digest,
    ) -> impl Future<Output = ()> + Send;

    /// `actor` deprecated `package` at `version` no more.
    fn package_undeprecated(
        &self,
        actor: &Caller,
        repository: &Repository,
        package: &str,
        version: &str,
        tarball: &Digest,
    ) -> impl Future<Output = ()> + Send;

    /// `repository`'s declaration pointed it at another upstream.
    fn upstream_declared(
        &self,
        repository: &Repository,
        upstream: &Upstream,
    ) -> impl Future<Output = ()> + Send;

    /// `repository`'s declaration gave it other members to resolve through.
    fn members_declared(
        &self,
        repository: &Repository,
        members: &[RepositoryName],
    ) -> impl Future<Output = ()> + Send;
}

/// Who is asking and what they may do: what the registry needs of identity and authorisation, in
/// its own words, bound to `Identity` and `Authorisation` at the composition root.
pub trait RepositoryAccess: Send + Sync {
    /// Who a request is: anonymous without a bearer token, nobody when its token names nobody
    /// any more.
    fn caller(&self, bearer: Option<&str>) -> impl Future<Output = Asking> + Send;

    /// Whether `caller` may do `action` on `repository`, as its grants and its token's scope say.
    fn decide(
        &self,
        caller: &Caller,
        action: Action,
        repository: &Repository,
    ) -> impl Future<Output = Access> + Send;
}

/// Who a request turned out to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asking {
    As(Caller),
    /// A bearer token that names nobody: expired, revoked, or not this install's.
    Nobody,
    /// Identity could not answer.
    Undecidable,
}

/// The answer to *may they?*
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Granted,
    Refused,
    /// Authorisation could not answer: a pull is served all the same, a write is not.
    Undecidable,
}

#[derive(Debug, thiserror::Error)]
pub enum RepositoriesError {
    #[error("a repository named `{0}` already exists")]
    NameTaken(RepositoryName),
    #[error("the repositories are unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// JSON documents the store holds, as they were pushed: manifests, and attestations.
pub trait JsonDocuments: Send + Sync {
    /// The bytes under `digest`; none when there are more than `at_most`.
    fn read(
        &self,
        digest: &Digest,
        at_most: usize,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, JsonDocumentError>> + Send;

    /// What the document under `digest` says it is, told without holding it whole.
    fn declared_type(
        &self,
        digest: &Digest,
        at_most: u64,
    ) -> impl Future<Output = Result<ReadThrough, JsonDocumentError>> + Send;
}

/// What reading a document through told, and how many bytes of it were read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadThrough {
    pub declared: DeclaredType,
    pub length: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeclaredType {
    /// The `_type` of the one JSON object the document is.
    Of(String),
    /// Not one JSON object, or one without a `_type`.
    None,
    /// Longer than its reader accepts.
    TooLarge,
}

#[derive(Debug, thiserror::Error)]
#[error("a document cannot be read back: {0}")]
pub struct JsonDocumentError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// Manifests a remote repository's indexes list and it does not hold.
pub trait MissingManifests: Send + Sync {
    /// Starts fetching `digest` into `repository` with all it needs, or joins the fetch already
    /// running, which goes on even when nobody waits for it any more.
    fn fetch(
        &self,
        repository: &RepositoryName,
        digest: &Digest,
    ) -> impl Future<Output = Result<(), NotFetched>> + Send + 'static;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotFetched {
    #[error("the repository has no upstream to fetch from")]
    NoUpstream,
    #[error("the upstream did not give the manifest")]
    NotGiven,
    #[error("too many manifests are waiting to be fetched")]
    TooManyWaiting,
}

/// Where many artefacts are held at once, whoever asks.
pub trait ManifestHolders: Send + Sync {
    /// Each repository holding one of `digests` as a manifest, by name.
    fn holders_of(
        &self,
        digests: &[Digest],
    ) -> impl Future<Output = Result<Vec<ManifestHolder>, PlacementsError>> + Send;
}

/// A repository holding a manifest, and the declared one whose grants decide who may read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestHolder {
    pub digest: String,
    pub repository: String,
    pub authority: uuid::Uuid,
}

/// What an artefact's promotion is decided by.
pub trait PromotedImages: Send + Sync {
    /// The images promoting `digest` out of `source` is decided by, never none.
    fn images_of(
        &self,
        source: &RepositoryName,
        digest: &Digest,
    ) -> impl Future<Output = Result<Vec<PromotedImage>, PromotedImagesError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum PromotedImagesError {
    #[error("the artefact cannot be judged: {0:?}")]
    Unjudgeable(Box<Unjudgeable>),
    #[error("what the artefact lists could not be read: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// What became of a manifest retention no longer keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expiry {
    Expired,
    /// It came to matter since retention read the repository.
    Kept,
    NotHeld,
}

/// Where pushed manifests and their tags are recorded.
pub trait Manifests: Send + Sync {
    /// Records the manifest, its tag if it has one, and `artefact.ingested`: all of them or none.
    fn record(
        &self,
        manifest: &PushedManifest,
    ) -> impl Future<Output = Result<(), ManifestsError>> + Send;

    /// Records manifests another repository already holds, in order, without a new
    /// `artefact.ingested`: all of them or none.
    fn promote(
        &self,
        manifests: &[PushedManifest],
    ) -> impl Future<Output = Result<(), ManifestsError>> + Send;

    /// The manifest `repository` holds under `digest`, if it holds one.
    fn kept(
        &self,
        repository: &RepositoryName,
        digest: &Digest,
    ) -> impl Future<Output = Result<Option<KeptManifest>, ManifestsError>> + Send;

    /// Removes the manifest from `repository` with the tags on it; false when it was never there.
    fn delete(
        &self,
        repository: &RepositoryName,
        digest: &Digest,
    ) -> impl Future<Output = Result<bool, ManifestsError>> + Send;

    /// Removes the manifest as `delete` does, unless a manifest still held lists it or a tag was
    /// moved onto it after `read_at`.
    fn expire(
        &self,
        repository: &RepositoryName,
        digest: &Digest,
        read_at: OffsetDateTime,
    ) -> impl Future<Output = Result<Expiry, ManifestsError>> + Send;

    /// Every manifest the repository holds, as retention weighs it.
    fn held(
        &self,
        repository: &RepositoryName,
    ) -> impl Future<Output = Result<Vec<HeldManifest>, ManifestsError>> + Send;

    /// Whether `repository` holds `digest`: as a manifest, as a blob one of its manifests
    /// references, or as a blob uploaded or mounted into it.
    fn holds(
        &self,
        repository: &RepositoryName,
        digest: &Digest,
    ) -> impl Future<Output = Result<bool, ManifestsError>> + Send;

    /// Whether an index `repository` holds lists `digest`, held or not.
    fn lists(
        &self,
        repository: &RepositoryName,
        digest: &Digest,
    ) -> impl Future<Output = Result<bool, ManifestsError>> + Send;

    /// Records that `principal` started `upload` in `repository`.
    fn begin_upload(
        &self,
        upload: UploadId,
        repository: &RepositoryName,
        principal: PrincipalId,
    ) -> impl Future<Output = Result<(), ManifestsError>> + Send;

    /// Whether `principal` started `upload` in `repository`.
    fn is_upload_of(
        &self,
        upload: UploadId,
        repository: &RepositoryName,
        principal: PrincipalId,
    ) -> impl Future<Output = Result<bool, ManifestsError>> + Send;

    /// Records that `upload` just received bytes.
    fn touch_upload(
        &self,
        upload: UploadId,
    ) -> impl Future<Output = Result<(), ManifestsError>> + Send;

    /// The uploads that have received no bytes for longer than `idle`, the longest idle first.
    fn idle_uploads(
        &self,
        idle: std::time::Duration,
    ) -> impl Future<Output = Result<Vec<UploadId>, ManifestsError>> + Send;

    /// Forgets who started `upload`, once it is finished or cancelled.
    fn end_upload(
        &self,
        upload: UploadId,
    ) -> impl Future<Output = Result<(), ManifestsError>> + Send;

    /// Records that a blob was uploaded or mounted into `repository`.
    fn hold(
        &self,
        repository: &RepositoryName,
        digest: &Digest,
    ) -> impl Future<Output = Result<(), ManifestsError>> + Send;

    /// Bytes the repository holds: its manifests and every blob they reference, each counted once.
    fn usage(
        &self,
        repository: &RepositoryName,
    ) -> impl Future<Output = Result<u64, ManifestsError>> + Send;

    /// Records that a virtual repository served `digest` under `requested` from `source`.
    fn record_resolution(
        &self,
        requested: &RepositoryName,
        digest: &Digest,
        source: &RepositoryName,
    ) -> impl Future<Output = Result<(), ManifestsError>> + Send;

    /// Moves `tag` of `repository` from `from` onto `to`, held there, as the system; whether it
    /// still named `from` and moved.
    fn move_tag(
        &self,
        repository: &RepositoryName,
        tag: &TagName,
        from: &Digest,
        to: &Digest,
    ) -> impl Future<Output = Result<bool, ManifestsError>> + Send;

    /// Records that the upstream moved `tag` to `upstream` while `repository` keeps `cached`.
    fn record_divergence(
        &self,
        repository: &RepositoryName,
        tag: &TagName,
        cached: &Digest,
        upstream: &Digest,
    ) -> impl Future<Output = Result<(), ManifestsError>> + Send;

    /// What `repository` holds under `tag`, and what it last learnt of it upstream; none when it
    /// holds no such tag.
    fn followed_tag(
        &self,
        repository: &RepositoryName,
        tag: &TagName,
    ) -> impl Future<Output = Result<Option<FollowedTag>, ManifestsError>> + Send;

    /// Keeps where the upstream says `tag` points now, none when it names nothing.
    fn tag_checked(
        &self,
        repository: &RepositoryName,
        tag: &TagName,
        upstream: Option<&Digest>,
    ) -> impl Future<Output = Result<(), ManifestsError>> + Send;

    /// Leaves the upstream of `tag` alone until `retry_after`.
    fn tag_unanswered(
        &self,
        repository: &RepositoryName,
        tag: &TagName,
        retry_after: OffsetDateTime,
    ) -> impl Future<Output = Result<(), ManifestsError>> + Send;

    /// Asks a worker to ask the upstream of `repository` again what is attached to `digest`, and to
    /// each index it holds listing it, once per `interval` however many ask, where it is a remote
    /// repository that holds them; whether this ask was the one for any.
    fn want_attachments(
        &self,
        repository: &RepositoryName,
        digest: &Digest,
        interval: std::time::Duration,
    ) -> impl Future<Output = Result<bool, ManifestsError>> + Send;

    /// Forgets that the upstream of `repository` could not be asked what is attached to `digest`.
    fn forget_attachments_to_ask(
        &self,
        repository: &RepositoryName,
        digest: &Digest,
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

/// What is kept of the images removed from remote repositories: when each was first fetched.
pub trait RemovedFetches: Send + Sync {
    /// Forgets those removed before `moment`: one fetched again after that starts its age anew.
    fn forget_removed_before(
        &self,
        moment: OffsetDateTime,
    ) -> impl Future<Output = Result<(), ManifestsError>> + Send;
}

/// The image manifests held that composition may not have read yet.
pub trait UncomposedManifests: Send + Sync {
    /// The image manifests pushed before `pushed_before` and never examined, as their push
    /// ingested them, oldest first: at most `limit` of them.
    fn images_never_examined(
        &self,
        pushed_before: OffsetDateTime,
        limit: u64,
    ) -> impl Future<Output = Result<Vec<ArtefactIngested>, ManifestsError>> + Send;

    /// Notes the image manifests examined and found composed, so none is examined again.
    fn examined(
        &self,
        composed: &[ArtefactIngested],
    ) -> impl Future<Output = Result<(), ManifestsError>> + Send;

    /// Ingests a held image manifest again, as its push did, once however often it is asked.
    fn ingest_again(
        &self,
        ingested: &ArtefactIngested,
    ) -> impl Future<Output = Result<(), ManifestsError>> + Send;
}

/// Where the package versions a repository holds are kept, each with its tarball counted.
pub trait PackageVersions: Send + Sync {
    /// Holds `version`, its artefact and a reference on its tarball, all of them or none; a version
    /// already held is refused, whatever its tarball.
    fn hold(
        &self,
        version: &HeldVersion,
    ) -> impl Future<Output = Result<(), PackageVersionsError>> + Send;

    fn kept(
        &self,
        repository: &RepositoryName,
        package: &str,
        version: &str,
    ) -> impl Future<Output = Result<Option<KeptVersion>, PackageVersionsError>> + Send;

    /// Every version of `package` the repository holds, in the order they were published.
    fn of(
        &self,
        repository: &RepositoryName,
        package: &str,
    ) -> impl Future<Output = Result<Vec<KeptVersion>, PackageVersionsError>> + Send;

    /// Whether any of `repositories` holds a version of `package`, read in one question.
    fn is_held_in_any(
        &self,
        repositories: &[RepositoryName],
        package: &str,
    ) -> impl Future<Output = Result<bool, PackageVersionsError>> + Send;

    /// The version each of `package`'s tags points at, by tag.
    fn tags(
        &self,
        repository: &RepositoryName,
        package: &str,
    ) -> impl Future<Output = Result<BTreeMap<String, String>, PackageVersionsError>> + Send;

    /// Points `tag` at `version`, which the repository must hold.
    fn set_tag(
        &self,
        repository: &RepositoryName,
        package: &str,
        tag: &str,
        version: &str,
    ) -> impl Future<Output = Result<(), PackageVersionsError>> + Send;

    /// Deprecates `version` with `message`, or no more without one; answers its tarball when
    /// that changed its deprecation, none when it did not or the repository does not keep it.
    fn deprecate(
        &self,
        repository: &RepositoryName,
        package: &str,
        version: &str,
        message: Option<&str>,
    ) -> impl Future<Output = Result<Option<Digest>, PackageVersionsError>> + Send;

    /// The tarballs of the versions published before `published_before` and never ingested
    /// again, as their holding ingested them, oldest first: `limit` of them after the first
    /// `skipped`.
    fn tarballs_never_ingested_again(
        &self,
        published_before: OffsetDateTime,
        skipped: u64,
        limit: u64,
    ) -> impl Future<Output = Result<Vec<ArtefactIngested>, PackageVersionsError>> + Send;

    /// Publishes the package each of the next `limit` held versions not yet published so is held
    /// as, to be told at `due`, marking each in the same transaction; how many it published.
    fn publish_held_as(
        &self,
        limit: u64,
        due: OffsetDateTime,
    ) -> impl Future<Output = Result<u64, PackageVersionsError>> + Send;

    /// Ingests a held version's tarball again, as holding it did, once however often it is asked.
    fn ingest_again(
        &self,
        ingested: &ArtefactIngested,
    ) -> impl Future<Output = Result<(), PackageVersionsError>> + Send;

    /// Removes `tag`; answers the tarball of the version it pointed at, none when there was no
    /// such tag.
    fn remove_tag(
        &self,
        repository: &RepositoryName,
        package: &str,
        tag: &str,
    ) -> impl Future<Output = Result<Option<Digest>, PackageVersionsError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum PackageVersionsError {
    #[error("the repository already holds this version")]
    VersionTaken,
    #[error("the version would take its repository past its quota")]
    QuotaExceeded,
    #[error("the repository holds no such version")]
    VersionNotKept,
    #[error("the tarball {0} is not held or is being collected")]
    TarballNotHeld(Digest),
    #[error("the package versions are unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// Where pulls are kept, at most once an hour per manifest.
pub trait PullLog: Send + Sync {
    fn record_pulled(
        &self,
        pulled: &[(RepositoryName, Digest)],
    ) -> impl Future<Output = Result<(), PullLogError>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the pulls could not be recorded: {0}")]
pub struct PullLogError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// The npm registry a remote repository pulls through from.
pub trait PackageUpstream: Send + Sync {
    /// The package's document; none when upstream knows no such package.
    fn packument(
        &self,
        upstream: &Upstream,
        package: &str,
    ) -> impl Future<Output = Result<Option<UpstreamPackument>, PackageUpstreamError>> + Send;

    /// The tarball upstream serves at `url`, on its own origin; none when it holds none there.
    fn tarball(
        &self,
        upstream: &Upstream,
        url: &str,
    ) -> impl Future<Output = Result<Option<Bytes>, PackageUpstreamError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum PackageUpstreamError {
    #[error("the upstream cannot be reached: {0}")]
    Unreachable(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("the upstream refused with status {0}")]
    Refused(u16),
    /// The upstream limits requests, asking for a wait where it gave one.
    #[error("the upstream limits requests")]
    Limited { retry_after: Option<Duration> },
    #[error("the upstream's file is {} MiB, more than the {} MiB this registry reads", .bytes.div_ceil(MIB as u64), .limit / MIB)]
    TooLarge { bytes: u64, limit: usize },
    #[error(transparent)]
    OverBudget(#[from] ShareRefused),
    #[error("the upstream names a tarball on another origin")]
    ElsewhereServed,
    #[error("the upstream names a crate at an address that is not public")]
    PrivatelyServed,
}

/// A crate's index file as an upstream wrote it, and the entity tag it gave it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexFile {
    pub content: Bytes,
    pub entity_tag: Option<String>,
}

/// What an upstream answers for a crate's index file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexRead {
    Read(IndexFile),
    /// It is still the one held.
    Unchanged,
    /// The upstream files no such crate.
    Unknown,
}

/// The Cargo registry a remote repository pulls through from.
pub trait CrateUpstream: Send + Sync {
    /// The index file of `crate_name`, unless it is still the one `held` tags.
    fn index_file(
        &self,
        upstream: &Upstream,
        crate_name: &CrateName,
        held: Option<&str>,
    ) -> impl Future<Output = Result<IndexRead, PackageUpstreamError>> + Send;

    /// The `.crate` of `listed`, from wherever the index says its crates are; none when there is
    /// none there.
    fn crate_file(
        &self,
        upstream: &Upstream,
        listed: &ListedCrate,
    ) -> impl Future<Output = Result<Option<Bytes>, PackageUpstreamError>> + Send;
}

/// The index files a remote repository keeps from its upstream.
pub trait IndexFiles: Send + Sync {
    /// None when its upstream was never read for `crate_name`.
    fn kept(
        &self,
        repository: &RepositoryName,
        crate_name: &CrateName,
    ) -> impl Future<Output = Result<Option<IndexFile>, IndexFilesError>> + Send;

    /// Keeps `file` as the one read last for `crate_name`, asked for now.
    fn keep(
        &self,
        repository: &RepositoryName,
        crate_name: &CrateName,
        file: &IndexFile,
    ) -> impl Future<Output = Result<(), IndexFilesError>> + Send;

    /// Whether the upstream was last asked for `crate_name` longer ago than `fresh_for`: true for
    /// one caller alone, which asks it now.
    fn claim_read(
        &self,
        repository: &RepositoryName,
        crate_name: &CrateName,
        fresh_for: Duration,
    ) -> impl Future<Output = Result<bool, IndexFilesError>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the index files cannot be read: {0}")]
pub struct IndexFilesError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// The Maven repository a remote one pulls its files through from.
pub trait MavenUpstream: Send + Sync {
    /// The file at `path` below `upstream`, as it streams; none when the upstream holds none.
    fn file(
        &self,
        upstream: &Upstream,
        path: &str,
    ) -> impl Future<Output = Result<Option<Blob>, MavenUpstreamError>> + Send;
}

/// A tag a remote repository holds, and what it last learnt of it upstream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FollowedTag {
    pub held: Digest,
    /// Where the upstream last said it points; none when it never said, or names no such tag.
    pub upstream: Option<Digest>,
    /// When the upstream last answered, or the tag was pulled through or moved.
    pub checked_at: OffsetDateTime,
    /// Until when the upstream is left alone.
    pub retry_after: Option<OffsetDateTime>,
}

/// The tags of remote repositories, brought where their upstream has them before a pull is answered.
pub trait FollowedTags: Send + Sync {
    /// Brings `tag` of `repository` where its upstream has it, if that is due; whether it was.
    fn follow<'a>(&'a self, repository: &'a Repository, tag: &'a TagName) -> BoxFuture<'a, bool>;
}

/// The OCI registry a remote repository follows the tags of.
pub trait TagUpstream: Send + Sync {
    /// The digest `tag` points at in `upstream` now; none when the upstream names no such tag.
    fn points_to(
        &self,
        upstream: &Upstream,
        tag: &TagName,
    ) -> impl Future<Output = Result<Option<Digest>, TagUpstreamError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum TagUpstreamError {
    /// The upstream limits requests, asking for a wait where it gave one.
    #[error("the upstream limits requests")]
    Limited { retry_after: Option<Duration> },
    #[error("the upstream failed: {0}")]
    Failed(#[source] Box<dyn std::error::Error + Send + Sync>),
}

#[derive(Debug, thiserror::Error)]
pub enum MavenUpstreamError {
    /// The upstream limits requests, asking for a wait where it gave one.
    #[error("the upstream limits requests")]
    Limited { retry_after: Option<Duration> },
    #[error("the upstream failed: {0}")]
    Failed(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// What is read of a package's document: a large one is read whole only to list its versions.
#[derive(Debug, Clone, Copy)]
pub enum PackumentPart<'a> {
    Whole,
    DistTags,
    Version(&'a str),
}

/// The package documents a remote repository keeps from its upstream.
pub trait UpstreamPackuments: Send + Sync {
    /// The document kept for `package`, holding `part` at least; none when its upstream was never
    /// read for it.
    fn kept(
        &self,
        repository: &RepositoryName,
        package: &str,
        part: PackumentPart<'_>,
    ) -> impl Future<Output = Result<Option<KeptPackument>, UpstreamPackumentsError>> + Send;

    /// Keeps `packument` as the one read last for `package`.
    fn keep(
        &self,
        repository: &RepositoryName,
        package: &str,
        packument: &UpstreamPackument,
    ) -> impl Future<Output = Result<(), UpstreamPackumentsError>> + Send;

    /// Asks a worker to read `package`'s document again, once per `interval` however many ask,
    /// when the one kept was read longer ago than that; whether this ask was the one.
    fn ask_refresh(
        &self,
        repository: &RepositoryName,
        package: &str,
        interval: std::time::Duration,
    ) -> impl Future<Output = Result<bool, UpstreamPackumentsError>> + Send;

    /// Claims reading `package`'s document again, while it is older than `interval` and no
    /// other worker has held the claim for less than `lease`; when the kept one was read, which
    /// the refresh is made against.
    fn claim_refresh(
        &self,
        repository: &RepositoryName,
        package: &str,
        interval: std::time::Duration,
        lease: std::time::Duration,
    ) -> impl Future<Output = Result<Option<OffsetDateTime>, UpstreamPackumentsError>> + Send;

    /// Keeps `packument` as read again, if the kept one is still the one read at `claimed`, and
    /// gives the claim up; whether it was kept.
    fn refreshed(
        &self,
        repository: &RepositoryName,
        package: &str,
        packument: &UpstreamPackument,
        claimed: OffsetDateTime,
    ) -> impl Future<Output = Result<bool, UpstreamPackumentsError>> + Send;

    /// Gives a claim up without keeping anything.
    fn release_refresh(
        &self,
        repository: &RepositoryName,
        package: &str,
    ) -> impl Future<Output = Result<(), UpstreamPackumentsError>> + Send;

    /// Records that the upstream lists `upstream_integrity` for a version held with another.
    fn record_divergence(
        &self,
        repository: &RepositoryName,
        package: &str,
        version: &str,
        upstream_integrity: &str,
    ) -> impl Future<Output = Result<(), UpstreamPackumentsError>> + Send;
}

/// A package's upstream document, and when it was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptPackument {
    pub packument: UpstreamPackument,
    pub fetched_at: OffsetDateTime,
}

#[derive(Debug, thiserror::Error)]
#[error("the upstream documents cannot be read: {0}")]
pub struct UpstreamPackumentsError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// The versions a remote Maven repository read last from its upstream's metadata, by artifact.
pub trait RemoteMavenVersions: Send + Sync {
    /// What `repository` kept of its upstream's versions of `group`'s `artifact`; none when it
    /// never read them.
    fn kept(
        &self,
        repository: &RepositoryName,
        group: &str,
        artifact: &str,
    ) -> impl Future<Output = Result<Option<KeptUpstreamVersions>, RemoteMavenVersionsError>> + Send;

    /// Forgets the artifacts upstreams listed no version of, read before `before`; how many.
    fn forget_listing_none_read_before(
        &self,
        before: OffsetDateTime,
    ) -> impl Future<Output = Result<u64, RemoteMavenVersionsError>> + Send;

    /// Keeps `versions` as read from the upstream now.
    fn keep(
        &self,
        repository: &RepositoryName,
        group: &str,
        artifact: &str,
        versions: &ListedVersions,
    ) -> impl Future<Output = Result<(), RemoteMavenVersionsError>> + Send;
}

/// The versions an upstream listed for an artifact, and when the remote read them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptUpstreamVersions {
    pub versions: Vec<String>,
    pub plugins: Vec<MavenPlugin>,
    pub last_updated: Option<OffsetDateTime>,
    pub fetched_at: OffsetDateTime,
}

#[derive(Debug, thiserror::Error)]
#[error("the upstream versions kept cannot be read or written: {0}")]
pub struct RemoteMavenVersionsError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// Where the Maven files a repository holds are kept, each with its blob counted.
pub trait MavenFiles: Send + Sync {
    /// The file `coordinates` names in `repository`; none when it holds none.
    fn kept(
        &self,
        repository: &RepositoryName,
        coordinates: &MavenCoordinates,
    ) -> impl Future<Output = Result<Option<KeptMavenFile>, MavenFilesError>> + Send;

    /// Holds `file`, its artefact and a reference on its blob, all of them or none; a file
    /// already held is refused, whatever its bytes; a classifier-less jar is ingested.
    fn hold(
        &self,
        file: &HeldMavenFile,
    ) -> impl Future<Output = Result<(), MavenFilesError>> + Send;

    /// Holds the file `coordinates` names no more, and its reference on its blob, when it still
    /// holds the bytes digested as `digest`; otherwise changes nothing.
    fn withdraw(
        &self,
        repository: &RepositoryName,
        coordinates: &MavenCoordinates,
        digest: &Digest,
    ) -> impl Future<Output = Result<(), MavenFilesError>> + Send;

    /// The versions of `group`'s `artifact` the repository holds, in the order they were first
    /// deployed; none when it holds no file of it.
    fn versions(
        &self,
        repository: &RepositoryName,
        group: &str,
        artifact: &str,
    ) -> impl Future<Output = Result<Option<ArtifactVersions>, MavenFilesError>> + Send;

    /// The files `repository` holds of the builds of `group`'s `artifact` at the snapshot
    /// `version`, `1.0-SNAPSHOT`.
    fn snapshot_files(
        &self,
        repository: &RepositoryName,
        group: &str,
        artifact: &str,
        version: &str,
    ) -> impl Future<Output = Result<Vec<HeldSnapshotFile>, MavenFilesError>> + Send;

    /// The files `repository` holds of the release `file` belongs to.
    fn release_files(
        &self,
        repository: &RepositoryName,
        file: &MavenCoordinates,
    ) -> impl Future<Output = Result<Vec<MavenCoordinates>, MavenFilesError>> + Send;

    /// Bytes `repository` holds against its quota.
    fn usage(
        &self,
        repository: &RepositoryName,
    ) -> impl Future<Output = Result<u64, MavenFilesError>> + Send;

    /// Up to `limit` main archives deployed before `deployed_before` never ingested again, past
    /// the first `skipped`, oldest first, each as its ingestion announces it.
    fn main_archives_never_ingested_again(
        &self,
        deployed_before: OffsetDateTime,
        skipped: u64,
        limit: u64,
    ) -> impl Future<Output = Result<Vec<ArtefactIngested>, MavenFilesError>> + Send;

    /// Announces `ingested` again, once: nothing when its main archive was ingested again already.
    fn ingest_again(
        &self,
        ingested: &ArtefactIngested,
    ) -> impl Future<Output = Result<(), MavenFilesError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum MavenFilesError {
    #[error("the file is already held")]
    Taken,
    #[error("the file would take its repository past its quota")]
    QuotaExceeded,
    #[error("the blob {0} is not held")]
    BlobNotHeld(Digest),
    #[error("the Maven files are unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// The refusals each reader met, so that a refused pull reaches the audit trail once per reader.
pub trait RefusalsMet: Send + Sync {
    /// Marks `refusal` met by `reader`, answering whether this was the first time.
    fn first_met(
        &self,
        reader: PrincipalId,
        refusal: &DenialReference,
    ) -> impl Future<Output = Result<bool, RefusalsMetUnavailable>> + Send;

    /// Forgets that `reader` met `refusal`, so that meeting it again counts as the first time.
    fn forget(
        &self,
        reader: PrincipalId,
        refusal: &DenialReference,
    ) -> impl Future<Output = Result<(), RefusalsMetUnavailable>> + Send;

    /// Forgets every refusal met before the audit record kept for `months` begins, answering how
    /// many.
    fn forget_met_past_retention(
        &self,
        months: u16,
    ) -> impl Future<Output = Result<u64, RefusalsMetUnavailable>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the refusals met cannot be read: {0}")]
pub struct RefusalsMetUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);
