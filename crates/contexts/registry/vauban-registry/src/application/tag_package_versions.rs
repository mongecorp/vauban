use std::collections::BTreeMap;

use vauban_identity_contract::{Action, Caller};

use super::port::{
    Access, AuditTrail, PackageVersions, PackageVersionsError, Repositories, RepositoryAccess,
};
use super::read_package_versions::readable;
use crate::domain::{Repository, RepositoryName};

/// Points a package's tags at its versions, lists and removes them, each change accounted for.
pub struct PackageTagging<R, G, V, T> {
    pub repositories: R,
    pub access: G,
    pub versions: V,
    pub trail: T,
}

#[derive(Debug, thiserror::Error)]
pub enum TaggingRefused {
    #[error("no repository `{0}` is declared")]
    UnknownRepository(RepositoryName),
    #[error("the caller may not tag in `{0}`")]
    NotPermitted(RepositoryName),
    #[error("`{0}` is retired")]
    Retired(RepositoryName),
    #[error("the repository holds no such version")]
    VersionNotKept,
    #[error("the package has no such tag")]
    TagNotKept,
    #[error("tagging is unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

impl<R, G, V, T> PackageTagging<R, G, V, T>
where
    R: Repositories,
    G: RepositoryAccess,
    V: PackageVersions,
    T: AuditTrail,
{
    /// The version each of `package`'s tags points at; none alike for a repository nobody
    /// declared and one the caller may not read.
    pub async fn tags(
        &self,
        caller: &Caller,
        repository: &RepositoryName,
        package: &str,
    ) -> Result<BTreeMap<String, String>, TaggingRefused> {
        let readable = readable(&self.repositories, &self.access, caller, repository)
            .await
            .map_err(|error| TaggingRefused::Unavailable(Box::new(error)))?;
        if readable.is_none() {
            return Ok(BTreeMap::new());
        }
        self.versions
            .tags(repository, package)
            .await
            .map_err(unavailable)
    }

    /// Points `tag` at `version`, on `caller`'s account.
    pub async fn set(
        &self,
        caller: &Caller,
        repository: &RepositoryName,
        package: &str,
        tag: &str,
        version: &str,
    ) -> Result<(), TaggingRefused> {
        let kept = self.writable(caller, repository).await?;
        let Some(tagged) = self
            .versions
            .kept(repository, package, version)
            .await
            .map_err(unavailable)?
        else {
            return Err(TaggingRefused::VersionNotKept);
        };
        self.versions
            .set_tag(repository, package, tag, version)
            .await
            .map_err(|error| match error {
                PackageVersionsError::VersionNotKept => TaggingRefused::VersionNotKept,
                other => unavailable(other),
            })?;
        self.trail
            .package_tag_set(caller, &kept, &tagged.tarball)
            .await;
        Ok(())
    }

    /// Removes `tag`, on `caller`'s account.
    pub async fn remove(
        &self,
        caller: &Caller,
        repository: &RepositoryName,
        package: &str,
        tag: &str,
    ) -> Result<(), TaggingRefused> {
        let kept = self.writable(caller, repository).await?;
        let Some(version) = self
            .versions
            .remove_tag(repository, package, tag)
            .await
            .map_err(unavailable)?
        else {
            return Err(TaggingRefused::TagNotKept);
        };
        let untagged = self
            .versions
            .kept(repository, package, &version)
            .await
            .map_err(unavailable)?
            .expect("a tag points at a version its repository holds");
        self.trail
            .package_tag_removed(caller, &kept, &untagged.tarball)
            .await;
        Ok(())
    }

    /// The repository `caller` may change, refused when they may not or it is retired.
    async fn writable(
        &self,
        caller: &Caller,
        repository: &RepositoryName,
    ) -> Result<Repository, TaggingRefused> {
        let Some(kept) = self
            .repositories
            .find(repository)
            .await
            .map_err(unavailable)?
        else {
            return Err(TaggingRefused::UnknownRepository(repository.clone()));
        };
        match self.access.decide(caller, Action::Write, &kept).await {
            Access::Granted => {}
            Access::Refused => return Err(TaggingRefused::NotPermitted(repository.clone())),
            Access::Undecidable => return Err(unavailable(Undecidable)),
        }
        match kept.is_retired() {
            true => Err(TaggingRefused::Retired(repository.clone())),
            false => Ok(kept),
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("authorisation could not decide whether the caller may tag")]
struct Undecidable;

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> TaggingRefused {
    TaggingRefused::Unavailable(Box::new(error))
}
