use vauban_identity_contract::{Action, Caller};

use super::port::{Access, PackageVersions, Repositories, RepositoryAccess};
use crate::domain::{KeptVersion, Repository, RepositoryName};

/// Reads the package versions the repositories hold, as far as a caller may read them.
pub struct PackageReading<R, G, V> {
    pub repositories: R,
    pub access: G,
    pub versions: V,
}

#[derive(Debug, thiserror::Error)]
#[error("the package versions are unavailable: {0}")]
pub struct PackageReadingUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);

impl<R, G, V> PackageReading<R, G, V>
where
    R: Repositories,
    G: RepositoryAccess,
    V: PackageVersions,
{
    /// Every version of `package` in `repository`, in the order they were published; none alike
    /// for a package never published, a repository nobody declared and one the caller may not
    /// read. A read is served when authorisation cannot answer, as a pull is.
    pub async fn versions(
        &self,
        caller: &Caller,
        repository: &RepositoryName,
        package: &str,
    ) -> Result<Vec<KeptVersion>, PackageReadingUnavailable> {
        if readable(&self.repositories, &self.access, caller, repository)
            .await?
            .is_none()
        {
            return Ok(Vec::new());
        }
        self.versions
            .of(repository, package)
            .await
            .map_err(unavailable)
    }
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
    PackageReadingUnavailable(Box::new(error))
}
