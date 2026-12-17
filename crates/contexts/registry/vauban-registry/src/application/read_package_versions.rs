use vauban_identity_contract::{Action, Caller};

use super::port::{Access, PackageVersions, Repositories, RepositoryAccess};
use crate::domain::{KeptVersion, RepositoryName};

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
        let Some(kept) = self
            .repositories
            .find(repository)
            .await
            .map_err(unavailable)?
        else {
            return Ok(Vec::new());
        };
        let access = self.access.decide(caller, Action::Read, &kept).await;
        if access == Access::Refused {
            return Ok(Vec::new());
        }
        self.versions
            .of(repository, package)
            .await
            .map_err(unavailable)
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> PackageReadingUnavailable {
    PackageReadingUnavailable(Box::new(error))
}
