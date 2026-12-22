use std::sync::Arc;

use vauban_identity_contract::Caller;
use vauban_policy_contract::{Enforcement, PullDecision, Refusal, Undecided};
use vauban_storage::contract::{Blob, BlobStore};

use super::port::{
    PackageUpstream, PackageVersions, Repositories, RepositoryAccess, UpstreamPackuments,
};
use super::read_package_versions::{PackageReadingUnavailable, readable, unavailable};
use super::{PackagePullThrough, PulledThrough};
use crate::domain::{KeptVersion, Repository, RepositoryName};

/// Downloads the tarballs the repositories hold, as far as a caller may read them and policy
/// lets them pass.
pub struct PackageDownload<R, G, V, S, E, U, K> {
    pub repositories: R,
    pub access: G,
    pub versions: V,
    pub store: Arc<S>,
    pub enforcement: E,
    pub pull_through: PackagePullThrough<U, K>,
}

/// What a download of a version's tarball comes to.
pub enum Downloaded {
    Served(Blob),
    Refused(Box<Refusal>),
    /// Policy has not decided it yet; a retry may pass.
    Undecided(Undecided),
    /// Alike for a repository nobody declared, one the caller may not read and a version it
    /// does not hold.
    NotKept,
}

impl<R, G, V, S, E, U, K> PackageDownload<R, G, V, S, E, U, K>
where
    R: Repositories,
    G: RepositoryAccess,
    V: PackageVersions,
    S: BlobStore,
    E: Enforcement,
    U: PackageUpstream,
    K: UpstreamPackuments,
{
    /// The tarball of `package` at `version` in `repository`; asked of policy only where the
    /// repository enforces it, and served unevaluated as a pull is.
    pub async fn tarball(
        &self,
        caller: &Caller,
        repository: &RepositoryName,
        package: &str,
        version: &str,
    ) -> Result<Downloaded, PackageReadingUnavailable> {
        let Some(kept) = readable(&self.repositories, &self.access, caller, repository).await?
        else {
            return Ok(Downloaded::NotKept);
        };
        let Some(version) = self.held(&kept, package, version).await? else {
            return Ok(Downloaded::NotKept);
        };
        if kept.is_enforcement_enabled() {
            let decision = self
                .enforcement
                .on_pull(
                    &repository.to_string(),
                    kept.authority().as_uuid(),
                    &version.tarball,
                    &version.published_at,
                )
                .await;
            if let Some(undecided) = decision.undecided() {
                if undecided == Undecided::PolicyUnavailable {
                    tracing::warn!(%repository, digest = %version.tarball, "download refused as policy cannot be asked");
                }
                return Ok(Downloaded::Undecided(undecided));
            }
            match decision {
                PullDecision::Serve
                | PullDecision::RefuseUnjudged
                | PullDecision::RefuseCompositionNotRecorded
                | PullDecision::RefuseUnavailable => {}
                PullDecision::Refuse(refusal) => return Ok(Downloaded::Refused(Box::new(refusal))),
                PullDecision::ServeUnevaluated => {
                    tracing::warn!(%repository, digest = %version.tarball, "download served unevaluated");
                }
            }
        }
        let blob = self
            .store
            .get(&version.tarball)
            .await
            .map_err(unavailable)?;
        Ok(blob.map_or(Downloaded::NotKept, Downloaded::Served))
    }

    /// `version` of `package` as `repository` holds it; a remote's pulled through on its first
    /// download.
    async fn held(
        &self,
        repository: &Repository,
        package: &str,
        version: &str,
    ) -> Result<Option<KeptVersion>, PackageReadingUnavailable> {
        let name = repository.name();
        let held = self
            .versions
            .kept(name, package, version)
            .await
            .map_err(unavailable)?;
        if held.is_some() || repository.upstream().is_none() {
            return Ok(held);
        }
        let pulled = self
            .pull_through
            .hold(
                &self.repositories,
                &self.versions,
                self.store.as_ref(),
                repository,
                package,
                version,
            )
            .await?;
        if pulled == PulledThrough::Unlisted {
            return Ok(None);
        }
        self.versions
            .kept(name, package, version)
            .await
            .map_err(unavailable)
    }
}
