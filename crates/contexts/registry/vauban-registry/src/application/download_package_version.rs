use std::sync::Arc;

use vauban_identity_contract::Caller;
use vauban_policy_contract::{Enforcement, PullDecision, Refusal, Undecided};
use vauban_storage::contract::{Blob, BlobStore};

use super::port::{
    AuditTrail, PackageUpstream, PackageVersions, Repositories, RepositoryAccess,
    UpstreamPackuments,
};
use super::read_package_versions::{PackageReadingUnavailable, answering, readable, unavailable};
use super::{PackagePullThrough, PulledThrough};
use crate::domain::{KeptVersion, Repository, RepositoryKind, RepositoryName};

/// Downloads the tarballs the repositories hold, as far as a caller may read them and policy
/// lets them pass.
pub struct PackageDownload<R, G, V, S, E, U, K, T> {
    pub repositories: R,
    pub access: G,
    pub versions: V,
    pub store: Arc<S>,
    pub enforcement: E,
    pub pull_through: PackagePullThrough<U, K>,
    /// Where a download policy refuses is accounted for.
    pub trail: T,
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

impl<R, G, V, S, E, U, K, T> PackageDownload<R, G, V, S, E, U, K, T>
where
    R: Repositories,
    G: RepositoryAccess,
    V: PackageVersions,
    S: BlobStore,
    E: Enforcement,
    U: PackageUpstream,
    K: UpstreamPackuments,
    T: AuditTrail,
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
        let Some((holder, version)) = self.held_through(caller, &kept, package, version).await?
        else {
            return Ok(Downloaded::NotKept);
        };
        if let Some(stopped) = self.judged(caller, &kept, &version).await {
            return Ok(stopped);
        }
        if holder.name() != kept.name()
            && let Some(stopped) = self.judged(caller, &holder, &version).await
        {
            return Ok(stopped);
        }
        let blob = self
            .store
            .get(&version.tarball)
            .await
            .map_err(unavailable)?;
        Ok(blob.map_or(Downloaded::NotKept, Downloaded::Served))
    }

    /// The tarball of `package` at `version` in `repository`, as a HEAD tells it: policy is not
    /// asked.
    pub async fn head(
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
        let Some((_, version)) = self.held_through(caller, &kept, package, version).await? else {
            return Ok(Downloaded::NotKept);
        };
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
        if held.is_some() || repository.fetches_from().is_none() {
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

    /// The member that holds `version` of `package` for `repository`, and that version: the
    /// repository itself unless it is virtual, else the first of its members answering for the
    /// package that holds or lists it.
    async fn held_through(
        &self,
        caller: &Caller,
        repository: &Repository,
        package: &str,
        version: &str,
    ) -> Result<Option<(Repository, KeptVersion)>, PackageReadingUnavailable> {
        if repository.kind() != RepositoryKind::Virtual {
            let held = self.held(repository, package, version).await?;
            return Ok(held.map(|held| (repository.clone(), held)));
        }
        let members = answering(
            &self.repositories,
            &self.access,
            &self.versions,
            caller,
            repository,
            package,
        )
        .await?;
        for member in members {
            if let Some(held) = self.held(&member, package, version).await? {
                return Ok(Some((member, held)));
            }
        }
        Ok(None)
    }

    /// What policy stops a download of `version` from `repository` with, where the repository
    /// enforces it; none where the tarball may be served.
    async fn judged(
        &self,
        caller: &Caller,
        repository: &Repository,
        version: &KeptVersion,
    ) -> Option<Downloaded> {
        if !repository.is_enforcement_enabled() {
            return None;
        }
        let name = repository.name();
        let decision = self
            .enforcement
            .on_pull(
                &name.to_string(),
                repository.authority().as_uuid(),
                &version.tarball,
                &version.published_at,
            )
            .await;
        if let Some(undecided) = decision.undecided() {
            match undecided {
                Undecided::BeingEvaluated | Undecided::PolicyUnavailable => {}
                Undecided::GivenUp(step) => {
                    tracing::warn!(repository = %name, digest = %version.tarball, ?step, "download refused as evaluating the version was given up on");
                }
            }
            return Some(Downloaded::Undecided(undecided));
        }
        match decision {
            PullDecision::Refuse(refusal) => {
                self.trail
                    .pull_refused(caller, repository, &version.tarball, &refusal.reference)
                    .await;
                Some(Downloaded::Refused(Box::new(refusal)))
            }
            PullDecision::ServeUnevaluated => {
                tracing::warn!(repository = %name, digest = %version.tarball, "download served unevaluated");
                None
            }
            PullDecision::Serve
            | PullDecision::RefuseUnjudged
            | PullDecision::RefuseCompositionNotRecorded
            | PullDecision::RefuseGivenUp(_)
            | PullDecision::RefuseUnavailable => None,
        }
    }
}
