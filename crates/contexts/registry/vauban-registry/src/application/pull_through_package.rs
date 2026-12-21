//! What a remote npm repository reads from its upstream, and keeps: a package's document, and
//! each tarball asked for, checked against the integrity its upstream lists.

use time::OffsetDateTime;
use vauban_identity_contract::PrincipalId;
use vauban_storage::contract::BlobStore;

use super::port::{
    KeptPackument, PackageUpstream, PackageUpstreamError, PackageVersions, PackageVersionsError,
    Repositories, UpstreamPackuments,
};
use super::publish_package_version::digest_of;
use crate::domain::{HeldVersion, IntegrityRefused, Repository, UpstreamOutcome};

/// The upstream a remote repository pulls through from, and the documents it keeps from it.
pub struct PackagePullThrough<U, K> {
    pub upstream: U,
    pub packuments: K,
}

/// What pulling a version through comes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PulledThrough {
    Held,
    /// Its upstream lists no such version, or holds no tarball for it.
    Unlisted,
}

#[derive(Debug, thiserror::Error)]
pub enum PullThroughFailed {
    #[error(transparent)]
    Upstream(#[from] PackageUpstreamError),
    #[error(transparent)]
    Integrity(#[from] IntegrityRefused),
    #[error("what the remote keeps cannot be read or written: {0}")]
    Kept(#[source] Box<dyn std::error::Error + Send + Sync>),
}

fn kept(error: impl std::error::Error + Send + Sync + 'static) -> PullThroughFailed {
    PullThroughFailed::Kept(Box::new(error))
}

/// Whether a kept document still answers for its package without asking its upstream again.
fn is_fresh(_: &KeptPackument) -> bool {
    true
}

impl<U: PackageUpstream, K: UpstreamPackuments> PackagePullThrough<U, K> {
    /// The upstream document of `package` the remote `repository` answers from: the one kept,
    /// else the one its upstream serves, kept; none for a repository that is not a remote or a
    /// package its upstream does not know.
    pub async fn packument(
        &self,
        repositories: &impl Repositories,
        repository: &Repository,
        package: &str,
    ) -> Result<Option<KeptPackument>, PullThroughFailed> {
        let Some(upstream) = repository.upstream() else {
            return Ok(None);
        };
        let name = repository.name();
        let kept_packument = self.packuments.kept(name, package).await.map_err(kept)?;
        if let Some(fresh) = kept_packument.filter(is_fresh) {
            return Ok(Some(fresh));
        }
        let read = self.upstream.packument(upstream, package).await;
        record(repositories, repository, read.is_ok()).await;
        let Some(packument) = read? else {
            return Ok(None);
        };
        self.packuments
            .keep(name, package, &packument)
            .await
            .map_err(kept)?;
        Ok(Some(KeptPackument {
            packument,
            fetched_at: OffsetDateTime::now_utc(),
        }))
    }

    /// Holds `version` of `package` in the remote `repository` as its upstream lists it, its
    /// tarball checked against the integrity listed and stored.
    pub async fn hold(
        &self,
        repositories: &impl Repositories,
        versions: &impl PackageVersions,
        store: &impl BlobStore,
        repository: &Repository,
        package: &str,
        version: &str,
    ) -> Result<PulledThrough, PullThroughFailed> {
        let listed = self
            .packument(repositories, repository, package)
            .await?
            .and_then(|kept| kept.packument.version(version));
        let (Some(listed), Some(upstream)) = (listed, repository.upstream()) else {
            return Ok(PulledThrough::Unlisted);
        };
        let read = self.upstream.tarball(upstream, &listed.tarball).await;
        record(repositories, repository, read.is_ok()).await;
        let Some(tarball) = read? else {
            return Ok(PulledThrough::Unlisted);
        };
        let integrity = listed.integrity.verify(&tarball)?;
        let digest = digest_of(&tarball);
        store.put(&digest, tarball.as_slice()).await.map_err(kept)?;
        let held = HeldVersion {
            repository: repository.name().clone(),
            package: package.to_owned(),
            version: listed.version,
            tarball: digest,
            integrity,
            metadata: listed.metadata,
            published_by: PrincipalId::SYSTEM,
            tags: Vec::new(),
            published_at: listed.published_at,
        };
        match versions.hold(&held).await {
            Ok(()) | Err(PackageVersionsError::VersionTaken) => Ok(PulledThrough::Held),
            Err(other) => Err(kept(other)),
        }
    }
}

/// Keeps whether its upstream answered; failing to keep it never fails the read.
async fn record(repositories: &impl Repositories, repository: &Repository, is_reached: bool) {
    let outcome = match is_reached {
        true => UpstreamOutcome::Reached,
        false => UpstreamOutcome::Failed,
    };
    if let Err(error) = repositories
        .record_upstream(repository.authority(), outcome)
        .await
    {
        tracing::warn!(%error, "what the upstream answered could not be recorded");
    }
}
