use std::collections::BTreeMap;

use vauban_identity_contract::{Action, Caller};

use super::port::{Access, AuditTrail, PackageVersions, Repositories, RepositoryAccess};
use crate::domain::{Repository, RepositoryKind, RepositoryName};

/// Deprecates a package's versions with a message, or no more, each change accounted for.
pub struct PackageDeprecation<R, G, V, T> {
    pub repositories: R,
    pub access: G,
    pub versions: V,
    pub trail: T,
}

#[derive(Debug, thiserror::Error)]
pub enum DeprecationRefused {
    #[error("no repository `{0}` is declared")]
    UnknownRepository(RepositoryName),
    #[error("the caller may not deprecate in `{0}`")]
    NotPermitted(RepositoryName),
    #[error("`{0}` is retired")]
    Retired(RepositoryName),
    #[error("`{0}` is not a local repository: it holds only what its upstream or members hold")]
    NotLocal(RepositoryName),
    #[error("deprecating is unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

impl<R, G, V, T> PackageDeprecation<R, G, V, T>
where
    R: Repositories,
    G: RepositoryAccess,
    V: PackageVersions,
    T: AuditTrail,
{
    /// Deprecates each of `package`'s `versions` with its message, or no more without one, on
    /// `caller`'s account; a version the repository does not keep is ignored, and only a version
    /// whose deprecation changed is accounted for.
    pub async fn deprecate(
        &self,
        caller: &Caller,
        repository: &RepositoryName,
        package: &str,
        versions: &BTreeMap<String, Option<String>>,
    ) -> Result<(), DeprecationRefused> {
        let kept = self.writable(caller, repository).await?;
        let held = self
            .versions
            .of(repository, package)
            .await
            .map_err(unavailable)?;
        let asked = held
            .iter()
            .filter_map(|held| Some((&held.version, versions.get(&held.version)?)));
        for (version, message) in asked {
            let changed = self
                .versions
                .deprecate(repository, package, version, message.as_deref())
                .await
                .map_err(unavailable)?;
            let Some(tarball) = changed else {
                continue;
            };
            match message {
                Some(_) => {
                    self.trail
                        .package_deprecated(caller, &kept, package, version, &tarball)
                        .await;
                }
                None => {
                    self.trail
                        .package_undeprecated(caller, &kept, package, version, &tarball)
                        .await;
                }
            }
        }
        Ok(())
    }

    /// The repository `caller` may change, refused when they may not or it is retired.
    async fn writable(
        &self,
        caller: &Caller,
        repository: &RepositoryName,
    ) -> Result<Repository, DeprecationRefused> {
        let Some(kept) = self
            .repositories
            .find(repository)
            .await
            .map_err(unavailable)?
        else {
            return Err(DeprecationRefused::UnknownRepository(repository.clone()));
        };
        let decided = self.access.decide(caller, Action::Write, &kept).await;
        match decided {
            Access::Granted => {}
            Access::Refused => return Err(DeprecationRefused::NotPermitted(repository.clone())),
            Access::Undecidable => return Err(unavailable(Undecidable)),
        }
        if kept.is_retired() {
            return Err(DeprecationRefused::Retired(repository.clone()));
        }
        match kept.kind() {
            RepositoryKind::Local => Ok(kept),
            _ => Err(DeprecationRefused::NotLocal(repository.clone())),
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("authorisation could not decide whether the caller may deprecate")]
struct Undecidable;

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> DeprecationRefused {
    DeprecationRefused::Unavailable(Box::new(error))
}
