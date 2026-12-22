use vauban_identity_contract::{Action, Caller};

use super::port::{
    Access, AuditTrail, PackageVersions, PackageVersionsError, Repositories, RepositoryAccess,
};
use crate::domain::{Repository, RepositoryKind, RepositoryName};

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
    #[error("`{0}` is not a local repository: it holds only what its upstream or members hold")]
    NotLocal(RepositoryName),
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
            .package_tag_set(caller, &kept, package, tag, &tagged.tarball)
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
        let Some(untagged) = self
            .versions
            .remove_tag(repository, package, tag)
            .await
            .map_err(unavailable)?
        else {
            return Err(TaggingRefused::TagNotKept);
        };
        self.trail
            .package_tag_removed(caller, &kept, package, tag, &untagged)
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
        if kept.is_retired() {
            return Err(TaggingRefused::Retired(repository.clone()));
        }
        match kept.kind() {
            RepositoryKind::Local => Ok(kept),
            _ => Err(TaggingRefused::NotLocal(repository.clone())),
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("authorisation could not decide whether the caller may tag")]
struct Undecidable;

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> TaggingRefused {
    TaggingRefused::Unavailable(Box::new(error))
}
