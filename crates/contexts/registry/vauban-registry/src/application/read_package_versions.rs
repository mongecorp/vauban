use std::collections::BTreeMap;

use vauban_identity_contract::{Action, Caller};

use super::port::{
    Access, KeptPackument, PackageUpstream, PackageVersions, Repositories, RepositoryAccess,
    UpstreamPackuments,
};
use super::{PackagePullThrough, PullThroughFailed};
use crate::domain::{KeptVersion, ListedVersion, Repository, RepositoryName};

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
    UpstreamFailed(#[source] PullThroughFailed),
}

impl From<PullThroughFailed> for PackageReadingUnavailable {
    fn from(failed: PullThroughFailed) -> Self {
        match failed {
            PullThroughFailed::Kept(error) => Self::Unavailable(error),
            upstream => Self::UpstreamFailed(upstream),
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
    /// nobody declared and one the caller may not read. A read is served when authorisation
    /// cannot answer, as a pull is.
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
        let held = self
            .versions
            .of(repository, package)
            .await
            .map_err(unavailable)?;
        let upstream = self
            .pull_through
            .packument(&self.repositories, &readable, package)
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
        let upstream = self
            .pull_through
            .packument(&self.repositories, &readable, package)
            .await?;
        match upstream {
            Some(upstream) => Ok(upstream.packument.dist_tags().into_iter().collect()),
            None => self
                .versions
                .tags(repository, package)
                .await
                .map_err(unavailable),
        }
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
            deprecated: version.metadata["deprecated"].as_str().map(str::to_owned),
            version: version.version,
            integrity,
            metadata: version.metadata,
            published_at: version.published_at.unwrap_or(upstream.fetched_at),
        });
    }
    listed.extend(held.into_iter().map(ListedVersion::from));
    listed
}

/// The repository `caller` reads `repository` as; none alike when nobody declared it and when
/// they may not read it. Served when authorisation cannot answer, as a pull is.
pub(super) async fn readable(
    repositories: &impl Repositories,
    access: &impl RepositoryAccess,
    caller: &Caller,
    repository: &RepositoryName,
) -> Result<Option<Repository>, PackageReadingUnavailable> {
    let Some(kept) = repositories.find(repository).await.map_err(unavailable)? else {
        return Ok(None);
    };
    let decided = access.decide(caller, Action::Read, &kept).await;
    match decided == Access::Refused {
        true => Ok(None),
        false => Ok(Some(kept)),
    }
}

pub(super) fn unavailable(
    error: impl std::error::Error + Send + Sync + 'static,
) -> PackageReadingUnavailable {
    PackageReadingUnavailable::Unavailable(Box::new(error))
}
