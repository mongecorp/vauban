use std::collections::BTreeMap;
use std::time::Duration;

use vauban_identity_contract::{Action, Caller};

use super::port::{
    Access, KeptPackument, PackageUpstream, PackageUpstreamError, PackageVersions, PackumentPart,
    Repositories, RepositoryAccess, UpstreamPackuments,
};
use super::{PackagePullThrough, PullThroughFailed};
use vauban_ecosystem::contract::Ecosystem;

use crate::domain::{
    KeptVersion, ListedVersion, Repository, RepositoryKind, RepositoryName, ResolutionOrder,
};

/// Reads the package versions the repositories hold, and those a remote's upstream lists, as far
/// as a caller may read them.
pub struct PackageReading<R, G, V, U, K> {
    pub repositories: R,
    pub access: G,
    pub versions: V,
    pub pull_through: PackagePullThrough<U, K>,
}

#[derive(Debug, thiserror::Error)]
pub enum PackageReadingUnavailable {
    #[error("the package versions are unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// The upstream a remote repository pulls through from failed it.
    #[error("the upstream failed: {0}")]
    UpstreamFailed(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// The upstream a remote repository pulls through from limits its requests, asking for a
    /// wait where it gave one.
    #[error("the upstream limits requests")]
    UpstreamLimited { retry_after: Option<Duration> },
    /// What the upstream serves is larger than this registry reads; no retry passes.
    #[error(transparent)]
    UpstreamTooLarge(PackageUpstreamError),
    /// Holding what was asked would take the repository past its quota; no retry passes.
    #[error(
        "the repository has no room left within its quota for what it would hold of its upstream"
    )]
    PastQuota,
}

impl From<PullThroughFailed> for PackageReadingUnavailable {
    fn from(failed: PullThroughFailed) -> Self {
        match failed {
            PullThroughFailed::Kept(error) => Self::Unavailable(error),
            PullThroughFailed::PastQuota => Self::PastQuota,
            PullThroughFailed::Upstream(PackageUpstreamError::OverBudget(refused)) => {
                Self::Unavailable(Box::new(refused))
            }
            PullThroughFailed::Upstream(too_large @ PackageUpstreamError::TooLarge { .. }) => {
                Self::UpstreamTooLarge(too_large)
            }
            PullThroughFailed::Upstream(PackageUpstreamError::Limited { retry_after }) => {
                Self::UpstreamLimited { retry_after }
            }
            upstream => Self::UpstreamFailed(Box::new(upstream)),
        }
    }
}

impl<R, G, V, U, K> PackageReading<R, G, V, U, K>
where
    R: Repositories,
    G: RepositoryAccess,
    V: PackageVersions,
    U: PackageUpstream,
    K: UpstreamPackuments,
{
    /// Every version of `package` in `repository`, in the order they were published, or a
    /// remote's upstream lists them; none alike for a package never published, a repository
    /// nobody declared and one the caller may not read. Unavailable when authorisation cannot
    /// answer, as a pull is.
    pub async fn versions(
        &self,
        caller: &Caller,
        repository: &RepositoryName,
        package: &str,
    ) -> Result<Vec<ListedVersion>, PackageReadingUnavailable> {
        let Some(readable) = readable(&self.repositories, &self.access, caller, repository).await?
        else {
            return Ok(Vec::new());
        };
        if readable.kind() != RepositoryKind::Virtual {
            return self.listed_in(&readable, package).await;
        }
        let mut listed: Vec<ListedVersion> = Vec::new();
        for member in answering(
            &self.repositories,
            &self.access,
            &self.versions,
            caller,
            &readable,
            package,
        )
        .await?
        {
            for version in self.listed_in(&member, package).await? {
                if !listed.iter().any(|kept| kept.version == version.version) {
                    listed.push(version);
                }
            }
        }
        Ok(listed)
    }

    /// The versions of `package` a repository that is not virtual holds, and a remote's
    /// upstream lists unless it is retired.
    async fn listed_in(
        &self,
        repository: &Repository,
        package: &str,
    ) -> Result<Vec<ListedVersion>, PackageReadingUnavailable> {
        let held = self
            .versions
            .of(repository.name(), package)
            .await
            .map_err(unavailable)?;
        if repository.is_retired() {
            return Ok(held.into_iter().map(ListedVersion::from).collect());
        }
        let upstream = self
            .pull_through
            .packument(
                &self.repositories,
                repository,
                package,
                PackumentPart::Whole,
            )
            .await?;
        Ok(match upstream {
            Some(upstream) => listed_upstream(&upstream, held),
            None => held.into_iter().map(ListedVersion::from).collect(),
        })
    }
}

impl<R, G, V, U, K> PackageReading<R, G, V, U, K>
where
    R: Repositories,
    G: RepositoryAccess,
    V: PackageVersions,
    U: PackageUpstream,
    K: UpstreamPackuments,
{
    /// The version each of `package`'s tags points at, a remote's as its upstream lists them;
    /// none alike for a repository nobody declared and one the caller may not read.
    pub async fn tags(
        &self,
        caller: &Caller,
        repository: &RepositoryName,
        package: &str,
    ) -> Result<BTreeMap<String, String>, PackageReadingUnavailable> {
        let Some(readable) = readable(&self.repositories, &self.access, caller, repository).await?
        else {
            return Ok(BTreeMap::new());
        };
        if readable.kind() != RepositoryKind::Virtual {
            return self.tags_in(&readable, package).await;
        }
        for member in answering(
            &self.repositories,
            &self.access,
            &self.versions,
            caller,
            &readable,
            package,
        )
        .await?
        {
            let tags = self.tags_in(&member, package).await?;
            if !tags.is_empty() {
                return Ok(tags);
            }
        }
        Ok(BTreeMap::new())
    }

    /// The tags of `package` in a repository that is not virtual, a remote's as its upstream
    /// lists them; a retired one's as last read, those of the versions it holds.
    async fn tags_in(
        &self,
        repository: &Repository,
        package: &str,
    ) -> Result<BTreeMap<String, String>, PackageReadingUnavailable> {
        let upstream = self
            .pull_through
            .packument(
                &self.repositories,
                repository,
                package,
                PackumentPart::DistTags,
            )
            .await?;
        let name = repository.name();
        let Some(upstream) = upstream else {
            let tags = self.versions.tags(name, package).await;
            return tags.map_err(unavailable);
        };
        let tags = upstream.packument.dist_tags().into_iter();
        if !repository.is_retired() {
            return Ok(tags.collect());
        }
        let held = self.versions.of(name, package).await.map_err(unavailable)?;
        Ok(tags
            .filter(|(_, version)| held.iter().any(|kept| kept.version == *version))
            .collect())
    }
}

/// The versions `upstream` lists, in its order, each one held as it is held; then each held
/// that it does not list.
fn listed_upstream(upstream: &KeptPackument, held: Vec<KeptVersion>) -> Vec<ListedVersion> {
    let mut listed = Vec::new();
    let mut held = held;
    for version in upstream.packument.versions() {
        if let Some(at) = held.iter().position(|kept| kept.version == version.version) {
            listed.push(ListedVersion::from(held.remove(at)));
            continue;
        }
        let Some(integrity) = version.integrity.served() else {
            continue;
        };
        listed.push(ListedVersion {
            deprecated: version.deprecated,
            version: version.version,
            integrity,
            metadata: version.metadata,
            published_at: version.published_at.unwrap_or(upstream.fetched_at),
        });
    }
    listed.extend(held.into_iter().map(ListedVersion::from));
    listed
}

/// The members of the virtual `group` that answer for `package` to `caller`, in resolution
/// order: those of npm it may read, only the local ones once any local member holds the package,
/// whether the caller may read it or not; unavailable when whether it may read one cannot be
/// decided.
pub(super) async fn answering(
    repositories: &impl Repositories,
    access: &impl RepositoryAccess,
    versions: &impl PackageVersions,
    caller: &Caller,
    group: &Repository,
    package: &str,
) -> Result<Vec<Repository>, PackageReadingUnavailable> {
    let mut members = Vec::new();
    let mut readable = Vec::new();
    for name in group.members() {
        let Some(member) = repositories.find(name).await.map_err(unavailable)? else {
            continue;
        };
        let is_granted = match access.decide(caller, Action::Read, &member).await {
            Access::Granted => true,
            Access::Refused => false,
            Access::Undecidable => return Err(unavailable(Undecidable)),
        };
        if member.ecosystem() != Ecosystem::Npm {
            continue;
        }
        if is_granted {
            readable.push(member.name().clone());
        }
        members.push(member);
    }
    let order = ResolutionOrder::new(members);
    let is_held_locally = is_held_locally(versions, &order, package).await?;
    Ok(order
        .repositories()
        .iter()
        .filter(|member| readable.contains(member.name()))
        .filter(|member| !is_held_locally || member.kind() == RepositoryKind::Local)
        .cloned()
        .collect())
}

/// Whether any local member of `order` holds `package`, asked once for all of them.
async fn is_held_locally(
    versions: &impl PackageVersions,
    order: &ResolutionOrder,
    package: &str,
) -> Result<bool, PackageReadingUnavailable> {
    let locals: Vec<RepositoryName> = order
        .repositories()
        .iter()
        .filter(|member| member.kind() == RepositoryKind::Local)
        .map(|member| member.name().clone())
        .collect();
    versions
        .is_held_in_any(&locals, package)
        .await
        .map_err(unavailable)
}

/// The repository `caller` reads `repository` as; none alike when nobody declared it and when
/// they may not read it. Unavailable when authorisation cannot answer, as a pull is.
pub(super) async fn readable(
    repositories: &impl Repositories,
    access: &impl RepositoryAccess,
    caller: &Caller,
    repository: &RepositoryName,
) -> Result<Option<Repository>, PackageReadingUnavailable> {
    let Some(kept) = repositories.find(repository).await.map_err(unavailable)? else {
        return Ok(None);
    };
    match access.decide(caller, Action::Read, &kept).await {
        Access::Granted => Ok(Some(kept)),
        Access::Refused => Ok(None),
        Access::Undecidable => Err(unavailable(Undecidable)),
    }
}

#[derive(Debug, thiserror::Error)]
#[error("authorisation could not decide whether the caller may read")]
struct Undecidable;

pub(super) fn unavailable(
    error: impl std::error::Error + Send + Sync + 'static,
) -> PackageReadingUnavailable {
    PackageReadingUnavailable::Unavailable(Box::new(error))
}
