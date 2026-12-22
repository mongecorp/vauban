use std::sync::Arc;

use sha2::{Digest as _, Sha256};
use vauban_identity_contract::{Action, Caller};
use vauban_storage::contract::{BlobStore, Digest};

use super::port::{
    Access, AuditTrail, PackageVersions, PackageVersionsError, Repositories, RepositoryAccess,
};
use crate::domain::{HeldVersion, PublishedVersion, Repository, RepositoryKind, RepositoryName};

/// Publishes package versions into the repositories that hold them.
pub struct PackagePublication<R, G, S, V, T> {
    pub repositories: R,
    pub access: G,
    pub store: Arc<S>,
    pub versions: V,
    pub trail: T,
}

#[derive(Debug, thiserror::Error)]
pub enum PublishRefused {
    #[error("no repository `{0}` is declared")]
    UnknownRepository(RepositoryName),
    #[error("the caller may not publish to `{0}`")]
    NotPermitted(RepositoryName),
    #[error("`{0}` is retired")]
    Retired(RepositoryName),
    #[error("`{0}` is not a local repository: it holds only what its upstream or members hold")]
    NotLocal(RepositoryName),
    #[error("{package}@{version} is already published")]
    VersionTaken { package: String, version: String },
    #[error("the version would take its repository past its quota")]
    QuotaExceeded,
    #[error("publishing is unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

impl<R, G, S, V, T> PackagePublication<R, G, S, V, T>
where
    R: Repositories,
    G: RepositoryAccess,
    S: BlobStore,
    V: PackageVersions,
    T: AuditTrail,
{
    /// Puts the tarball under its digest, then holds the version in `repository`, on `caller`'s
    /// account. A version already published is refused, whatever its tarball, before its tarball
    /// is stored, and the refusal accounted for.
    pub async fn publish(
        &self,
        caller: &Caller,
        repository: &RepositoryName,
        published: PublishedVersion,
    ) -> Result<(), PublishRefused> {
        let Some(kept) = self
            .repositories
            .find(repository)
            .await
            .map_err(unavailable)?
        else {
            return Err(PublishRefused::UnknownRepository(repository.clone()));
        };
        match self.access.decide(caller, Action::Write, &kept).await {
            Access::Granted => {}
            Access::Refused => return Err(PublishRefused::NotPermitted(repository.clone())),
            Access::Undecidable => return Err(unavailable(Undecidable)),
        }
        if kept.is_retired() {
            return Err(PublishRefused::Retired(repository.clone()));
        }
        if kept.kind() != RepositoryKind::Local {
            return Err(PublishRefused::NotLocal(repository.clone()));
        }
        let already = self
            .versions
            .kept(repository, &published.package, &published.version)
            .await
            .map_err(unavailable)?;
        if let Some(already) = already {
            self.trail
                .package_republish_refused(caller, &kept, &published.package, &already.tarball)
                .await;
            return Err(PublishRefused::VersionTaken {
                package: published.package,
                version: published.version,
            });
        }
        let tarball = digest_of(&published.tarball);
        self.store
            .put(&tarball, published.tarball.as_slice())
            .await
            .map_err(unavailable)?;
        let held = HeldVersion {
            repository: repository.clone(),
            package: published.package,
            version: published.version,
            tarball,
            integrity: published.integrity,
            metadata: published.metadata,
            published_by: caller.principal(),
            tags: published.tags,
            published_at: None,
        };
        match self.versions.hold(&held).await {
            Ok(()) => {}
            Err(PackageVersionsError::VersionTaken) => {
                return Err(self.overtaken(caller, &kept, held).await);
            }
            Err(PackageVersionsError::QuotaExceeded) => return Err(PublishRefused::QuotaExceeded),
            Err(other) => return Err(unavailable(other)),
        }
        for tag in &held.tags {
            self.trail
                .package_tag_set(caller, &kept, &held.package, tag, &held.tarball)
                .await;
        }
        Ok(())
    }

    /// Refuses `held`, whose version another publication held first, accounting for it against
    /// the tarball that one kept.
    async fn overtaken(
        &self,
        caller: &Caller,
        kept: &Repository,
        held: HeldVersion,
    ) -> PublishRefused {
        let already = self
            .versions
            .kept(&held.repository, &held.package, &held.version)
            .await;
        if let Ok(Some(already)) = already {
            self.trail
                .package_republish_refused(caller, kept, &held.package, &already.tarball)
                .await;
        }
        PublishRefused::VersionTaken {
            package: held.package,
            version: held.version,
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("authorisation could not decide whether the caller may publish")]
struct Undecidable;

pub(super) fn digest_of(content: &[u8]) -> Digest {
    let encoded: String = Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{encoded}")
        .parse()
        .expect("a SHA-256 in hex is a digest")
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> PublishRefused {
    PublishRefused::Unavailable(Box::new(error))
}
