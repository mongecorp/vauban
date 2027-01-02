use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use bytes::Bytes;
use time::OffsetDateTime;
use tokio::io::AsyncRead;
use vauban_identity_contract::Caller;
use vauban_intel_contract::{AskedPackage, PackageAdvisoriesUnavailable, PackageAdvisory};

use crate::contract::CrateName;
use crate::domain::{
    ChecksumAlgorithm, Deprecation, MavenPath, MavenPlugin, NpmVersion, Publication,
    SnapshotVersions, TagName,
};

/// A declared npm repository, by the name its requests address it under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NpmRepository {
    pub name: String,
}

/// A declared Maven repository, by the name its requests address it under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MavenRepository {
    pub name: String,
}

/// A declared Cargo repository, by the name its requests address it under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CargoRepository {
    pub name: String,
}

/// The declared Cargo repositories, and whether a caller may read each.
pub trait CargoRepositories: Send + Sync {
    /// None alike for a repository nobody declared and one of another ecosystem.
    fn find(
        &self,
        caller: &Caller,
        name: &str,
    ) -> impl Future<Output = Result<Option<FoundCargoRepository>, CargoRepositoriesUnavailable>> + Send;
}

/// The index files Cargo reads a repository's crates from.
pub trait CargoIndex: Send + Sync {
    /// None alike for a crate the repository does not know and a repository the caller may not read.
    fn index_file(
        &self,
        caller: &Caller,
        repository: &CargoRepository,
        crate_name: &CrateName,
    ) -> impl Future<Output = Result<Option<Bytes>, CratesUnavailable>> + Send;
}

/// The `.crate` files Cargo downloads from a repository.
pub trait CargoCrates: Send + Sync {
    /// `version` of the crate published as `name`.
    fn crate_file(
        &self,
        caller: &Caller,
        repository: &CargoRepository,
        name: &str,
        version: &str,
    ) -> impl Future<Output = Result<CrateFile, CratesUnavailable>> + Send;
}

pub enum CrateFile {
    Served {
        size: u64,
        content: Pin<Box<dyn AsyncRead + Send>>,
    },
    /// Refused by policy, under `rule`; `denial` is the reference people look the refusal up by,
    /// and `explanation` what the client is told beyond the rule, where policy words more.
    Refused {
        rule: String,
        denial: String,
        explanation: Option<String>,
    },
    /// Not decided by policy yet, as it is still evaluating the crate.
    BeingEvaluated,
    /// Never to be decided until an operator acts: reading the crate's composition failed.
    CompositionGivenUp,
    /// The same, matching the crate against the advisories having failed.
    MatchingGivenUp,
    /// Not decided by policy yet, as it cannot be asked.
    PolicyUnavailable,
    /// Alike for a repository the caller may not read and a version it does not hold.
    NotKept,
}

#[derive(Debug, thiserror::Error)]
pub enum CratesUnavailable {
    #[error("the crates are unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("the upstream failed: {0}")]
    UpstreamFailed(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// The upstream limits requests, asking for a wait where it gave one.
    #[error("the upstream limits requests")]
    UpstreamLimited { retry_after: Option<Duration> },
    /// Holding what was asked would take the repository past its quota; no retry passes.
    #[error(
        "the repository has no room left within its quota for what it would hold of its upstream"
    )]
    PastQuota,
}

/// A declared Cargo repository, as the caller asking for it may use it.
#[derive(Debug, PartialEq, Eq)]
pub enum FoundCargoRepository {
    Readable(CargoRepository),
    Unreadable,
}

#[derive(Debug, thiserror::Error)]
#[error("the Cargo repositories are unavailable: {0}")]
pub struct CargoRepositoriesUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// The declared Maven repositories, and whether a caller may read each.
pub trait MavenRepositories: Send + Sync {
    /// None alike for a repository nobody declared and one of another ecosystem.
    fn find(
        &self,
        caller: &Caller,
        name: &str,
    ) -> impl Future<Output = Result<Option<FoundMavenRepository>, MavenRepositoriesUnavailable>> + Send;
}

/// A declared Maven repository, as the caller asking for it may use it.
#[derive(Debug, PartialEq, Eq)]
pub enum FoundMavenRepository {
    Readable(MavenRepository),
    Unreadable,
}

#[derive(Debug, thiserror::Error)]
#[error("the Maven repositories are unavailable: {0}")]
pub struct MavenRepositoriesUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// Where Maven files are deployed, the checksums vouching for them verified.
pub trait MavenDeployments: Send + Sync {
    /// Holds the file `body` carries as `file`, in `repository`.
    fn deploy(
        &self,
        caller: &Caller,
        repository: &MavenRepository,
        file: &MavenPath,
        body: impl AsyncRead + Unpin + Send,
    ) -> impl Future<Output = Result<MavenDeployed, MavenDeployRefused>> + Send;

    /// Checks the checksum `stated` by `algorithm` for `file`, withdrawing the file when it does
    /// not match; none when the body states no checksum of that algorithm.
    fn verify(
        &self,
        caller: &Caller,
        repository: &MavenRepository,
        file: &MavenPath,
        algorithm: ChecksumAlgorithm,
        stated: Option<String>,
    ) -> impl Future<Output = Result<(), MavenDeployRefused>> + Send;

    /// Whether `caller` may deploy into `repository`.
    fn may_deploy(
        &self,
        caller: &Caller,
        repository: &MavenRepository,
    ) -> impl Future<Output = Result<(), MavenDeployRefused>> + Send;
}

/// What a deploy the repository took comes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MavenDeployed {
    Created,
    /// The same bytes were already held under the file's coordinates.
    AlreadyHeld,
}

#[derive(Debug, thiserror::Error)]
pub enum MavenDeployRefused {
    #[error("the caller may not deploy to this repository")]
    NotPermitted,
    #[error("the repository is retired")]
    Retired,
    #[error("{0} is a virtual repository: it takes no deploy. Deploy to a local repository.")]
    Virtual(String),
    #[error("{0} is a remote repository: it takes no deploy. Deploy to a local repository.")]
    Remote(String),
    #[error("the file is already deployed")]
    Taken,
    #[error("the file would take the repository past its quota")]
    QuotaExceeded,
    #[error("the file is larger than a repository takes")]
    TooLarge,
    #[error("no such file is deployed")]
    NotDeployed,
    #[error("the checksum does not match the file")]
    Mismatch,
    #[error("deploying is unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// Where the Maven files a repository holds are downloaded, as far as policy lets their release
/// pass.
pub trait MavenDownloads: Send + Sync {
    /// The file `file` names in `repository`, as far as the caller may read it and policy lets
    /// its release pass.
    fn file(
        &self,
        caller: &Caller,
        repository: &MavenRepository,
        file: &MavenPath,
    ) -> impl Future<Output = Result<MavenFileDownload, MavenDownloadsUnavailable>> + Send;

    /// The size of the file `file` names, policy unasked; none when it is not kept.
    fn size(
        &self,
        caller: &Caller,
        repository: &MavenRepository,
        file: &MavenPath,
    ) -> impl Future<Output = Result<Option<u64>, MavenDownloadsUnavailable>> + Send;

    /// The checksum by `algorithm` of the file `file` names, in lowercase hex, policy unasked;
    /// none when it is not kept.
    fn checksum(
        &self,
        caller: &Caller,
        repository: &MavenRepository,
        file: &MavenPath,
        algorithm: ChecksumAlgorithm,
    ) -> impl Future<Output = Result<Option<String>, MavenDownloadsUnavailable>> + Send;

    /// The versions of `group`'s `artifact` the caller may read; none when it holds none.
    fn artifact_versions(
        &self,
        caller: &Caller,
        repository: &MavenRepository,
        group: &str,
        artifact: &str,
    ) -> impl Future<Output = Result<Option<ArtifactVersions>, MavenDownloadsUnavailable>> + Send;

    /// What the metadata of the snapshot `version` of `group`'s `artifact` states, as far as the
    /// caller may read it; none when it holds no build of it.
    fn snapshot_versions(
        &self,
        caller: &Caller,
        repository: &MavenRepository,
        group: &str,
        artifact: &str,
        version: &str,
    ) -> impl Future<Output = Result<Option<SnapshotVersions>, MavenDownloadsUnavailable>> + Send;
}

/// The versions a repository holds of an artifact, in the order they were first deployed.
pub struct ArtifactVersions {
    pub versions: Vec<String>,
    /// For a group, the plugins its prefixes name.
    pub plugins: Vec<MavenPlugin>,
    pub last_updated: OffsetDateTime,
}

/// What a download of a Maven file comes to.
pub enum MavenFileDownload {
    Served {
        size: u64,
        content: Pin<Box<dyn AsyncRead + Send>>,
    },
    /// Refused by policy, under `rule`; `denial` is the reference people look the refusal up by,
    /// and `explanation` what the client is told beyond the rule, where policy words more.
    Refused {
        rule: String,
        denial: String,
        explanation: Option<String>,
    },
    /// Refused where the repository enforces policy, as its release holds files besides its pom
    /// yet no main archive to judge.
    WithoutMainArchive,
    /// Refused where the repository enforces policy, as its release holds more than one main
    /// archive and its pom packages none of them.
    WithSeveralMainArchives,
    /// Not decided by policy yet, as it is still evaluating the release; asked again after
    /// `retry_after`.
    BeingEvaluated { retry_after: Option<Duration> },
    /// Never to be decided until an operator acts: reading the release's composition failed.
    CompositionGivenUp,
    /// The same, matching the release against the advisories having failed.
    MatchingGivenUp,
    /// Not decided by policy yet, as it cannot be asked; asked again after `retry_after`.
    PolicyUnavailable { retry_after: Option<Duration> },
    /// Alike for a repository the caller may not read and a file it does not hold.
    NotKept,
}

#[derive(Debug, thiserror::Error)]
pub enum MavenDownloadsUnavailable {
    #[error("the Maven files are unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// The upstream a remote repository pulls through from failed it.
    #[error("the upstream failed: {0}")]
    UpstreamFailed(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// The upstream a remote repository pulls through from limits its requests, asking for a
    /// wait where it gave one.
    #[error("the upstream limits requests")]
    UpstreamLimited { retry_after: Option<Duration> },
    /// Holding what was asked would take the repository past its quota; no retry passes.
    #[error(
        "the repository has no room left within its quota for what it would hold of its upstream"
    )]
    PastQuota,
}

/// The declared npm repositories, and whether a caller may read each.
pub trait NpmRepositories: Send + Sync {
    /// None alike for a repository nobody declared and one of another ecosystem.
    fn find(
        &self,
        caller: &Caller,
        name: &str,
    ) -> impl Future<Output = Result<Option<FoundRepository>, NpmRepositoriesUnavailable>> + Send;

    /// Whether the caller may write to the declared repository `name`, decided before a
    /// publication's body is read; false alike for a repository nobody declared.
    fn writable(
        &self,
        caller: &Caller,
        name: &str,
    ) -> impl Future<Output = Result<bool, NpmRepositoriesUnavailable>> + Send;
}

/// A declared npm repository, as the caller asking for it may use it.
#[derive(Debug, PartialEq, Eq)]
pub enum FoundRepository {
    Readable(NpmRepository),
    Unreadable,
}

#[derive(Debug, thiserror::Error)]
#[error("the npm repositories are unavailable: {0}")]
pub struct NpmRepositoriesUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// The advisories filed against npm packages, as an audit asks of them.
pub trait NpmAdvisories: Send + Sync {
    /// Each asked package's advisories that affect one of its versions, by name; a package
    /// absent from the answer has none.
    fn affecting(
        &self,
        asked: &[AskedPackage],
    ) -> impl Future<
        Output = Result<HashMap<String, Vec<PackageAdvisory>>, PackageAdvisoriesUnavailable>,
    > + Send;
}

/// Where a published npm version is kept, in the repository it was published to.
pub trait NpmPackages: Send + Sync {
    /// Keeps `publication` on `caller`'s account; a version already kept is refused, whatever its
    /// tarball, as npm refuses it.
    fn publish(
        &self,
        caller: &Caller,
        repository: &NpmRepository,
        publication: Publication,
    ) -> impl Future<Output = Result<(), PublishRefused>> + Send;

    /// Deprecates each version `deprecation` sends that `repository` keeps, with its message, or
    /// deprecates it no more without one, on `caller`'s account; a version it does not keep is
    /// ignored.
    fn deprecate(
        &self,
        caller: &Caller,
        repository: &NpmRepository,
        deprecation: &Deprecation,
    ) -> impl Future<Output = Result<(), DeprecateRefused>> + Send;

    /// Every version of `package` in `repository`, in the order they were published; none alike
    /// for a package never published and one the caller may not read.
    fn versions(
        &self,
        caller: &Caller,
        repository: &NpmRepository,
        package: &str,
    ) -> impl Future<Output = Result<Vec<NpmVersion>, NpmPackagesUnavailable>> + Send;

    /// The tarball of `package` at `version` in `repository`, as far as the caller may read it
    /// and policy lets it pass.
    fn tarball(
        &self,
        caller: &Caller,
        repository: &NpmRepository,
        package: &str,
        version: &str,
    ) -> impl Future<Output = Result<NpmTarball, NpmPackagesUnavailable>> + Send;

    /// The tarball of `package` at `version` in `repository`, as a HEAD tells it: as far as the
    /// caller may read it, policy not asked.
    fn tarball_head(
        &self,
        caller: &Caller,
        repository: &NpmRepository,
        package: &str,
        version: &str,
    ) -> impl Future<Output = Result<NpmTarball, NpmPackagesUnavailable>> + Send;

    /// The version each of `package`'s dist-tags points at; none alike for a package without
    /// one and a repository the caller may not read.
    fn tags(
        &self,
        caller: &Caller,
        repository: &NpmRepository,
        package: &str,
    ) -> impl Future<Output = Result<BTreeMap<String, String>, NpmPackagesUnavailable>> + Send;

    /// Points `tag` at `version`, on `caller`'s account.
    fn set_tag(
        &self,
        caller: &Caller,
        repository: &NpmRepository,
        package: &str,
        tag: &TagName,
        version: &str,
    ) -> impl Future<Output = Result<(), TagRefused>> + Send;

    /// Removes `tag`, on `caller`'s account.
    fn remove_tag(
        &self,
        caller: &Caller,
        repository: &NpmRepository,
        package: &str,
        tag: &TagName,
    ) -> impl Future<Output = Result<(), TagRefused>> + Send;
}

/// Why versions could not be deprecated.
#[derive(Debug, thiserror::Error)]
pub enum DeprecateRefused {
    #[error("the caller may not deprecate in the repository")]
    NotPermitted,
    #[error("the repository is retired")]
    Retired,
    #[error("the repository is not a local one: it holds only what its upstream or members hold")]
    NotLocal,
    #[error("deprecating is unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// Why a dist-tag could not be set or removed.
#[derive(Debug, thiserror::Error)]
pub enum TagRefused {
    #[error("the caller may not tag in the repository")]
    NotPermitted,
    #[error("the repository is retired")]
    Retired,
    #[error("the repository is not a local one: it holds only what its upstream or members hold")]
    NotLocal,
    #[error("the repository holds no such version")]
    VersionNotKept,
    #[error("the package has no such tag")]
    TagNotKept,
    #[error("tagging is unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// What a download of a version's tarball comes to.
pub enum NpmTarball {
    Served {
        size: u64,
        content: Pin<Box<dyn AsyncRead + Send>>,
    },
    /// Refused by policy, under `rule`; `denial` is the reference people look the refusal up by,
    /// and `explanation` what the client is told beyond the rule, where policy words more.
    Refused {
        rule: String,
        denial: String,
        explanation: Option<String>,
    },
    /// Not decided by policy yet, as it is still evaluating the version; asked again after
    /// `retry_after`.
    BeingEvaluated { retry_after: Option<Duration> },
    /// Never to be decided until an operator acts: reading the version's composition failed.
    CompositionGivenUp,
    /// The same, matching the version against the advisories having failed.
    MatchingGivenUp,
    /// Not decided by policy yet, as it cannot be asked; asked again after `retry_after`.
    PolicyUnavailable { retry_after: Option<Duration> },
    /// Alike for a repository the caller may not read and a version it does not hold.
    NotKept,
}

#[derive(Debug, thiserror::Error)]
pub enum NpmPackagesUnavailable {
    #[error("the npm packages are unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// The upstream a remote repository pulls through from failed it.
    #[error("the upstream failed: {0}")]
    UpstreamFailed(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// The upstream a remote repository pulls through from limits its requests, asking for a
    /// wait where it gave one.
    #[error("the upstream limits requests")]
    UpstreamLimited { retry_after: Option<Duration> },
    /// What the upstream serves is larger than the registry reads; no retry passes.
    #[error("{0}")]
    UpstreamTooLarge(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// Holding what was asked would take the repository past its quota; no retry passes.
    #[error(
        "the repository has no room left within its quota for what it would hold of its upstream"
    )]
    PastQuota,
}

#[derive(Debug, thiserror::Error)]
pub enum PublishRefused {
    #[error("the caller may not publish to the repository")]
    NotPermitted,
    #[error("the repository is retired")]
    Retired,
    #[error("the repository is not a local one: it holds only what its upstream or members hold")]
    NotLocal,
    #[error("the version is already published")]
    VersionTaken,
    #[error("the version would take the repository past its quota")]
    QuotaExceeded,
    #[error("publishing is unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}
