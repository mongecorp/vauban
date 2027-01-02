use std::sync::Arc;

use vauban_ecosystem::contract::CrateName;
use vauban_identity_contract::{Caller, PrincipalId};
use vauban_policy_contract::Enforcement;
use vauban_storage::contract::BlobStore;

use super::download_package_version::judged;
use super::port::{
    AuditTrail, CrateUpstream, IndexFiles, PackageVersions, PackageVersionsError, Repositories,
    RepositoryAccess,
};
use super::publish_package_version::digest_of;
use super::pull_through_package::record;
use super::read_package_versions::{PackageReadingUnavailable, readable, unavailable};
use super::{Downloaded, IndexReading, PullThroughFailed};
use crate::domain::{
    HeldVersion, IntegrityRefused, KeptVersion, ListedCrate, Repository, RepositoryName,
};

/// Downloads the crates the repositories hold, a remote's pulled through on its first download, as
/// far as a caller may read them and policy lets them pass.
pub struct CrateDownload<R, G, U, K, V, S, E, T> {
    pub index: IndexReading<R, G, U, K>,
    pub versions: V,
    pub store: Arc<S>,
    pub enforcement: E,
    /// Where a download policy refuses is accounted for.
    pub trail: T,
}

impl<R, G, U, K, V, S, E, T> CrateDownload<R, G, U, K, V, S, E, T>
where
    R: Repositories,
    G: RepositoryAccess,
    U: CrateUpstream,
    K: IndexFiles,
    V: PackageVersions,
    S: BlobStore,
    E: Enforcement,
    T: AuditTrail,
{
    /// The `.crate` of `version` of the crate published as `name` in `repository`; asked of policy
    /// only where the repository enforces it.
    pub async fn crate_file(
        &self,
        caller: &Caller,
        repository: &RepositoryName,
        name: &str,
        version: &str,
    ) -> Result<Downloaded, PackageReadingUnavailable> {
        let index = &self.index;
        let Some(repository) =
            readable(&index.repositories, &index.access, caller, repository).await?
        else {
            return Ok(Downloaded::NotKept);
        };
        let Some(held) = self.held(&repository, name, version).await? else {
            return Ok(Downloaded::NotKept);
        };
        let stopped = judged(&self.enforcement, &self.trail, caller, &repository, &held).await;
        if let Some(stopped) = stopped {
            return Ok(stopped);
        }
        let blob = self.store.get(&held.tarball).await.map_err(unavailable)?;
        Ok(blob.map_or(Downloaded::NotKept, Downloaded::Served))
    }

    async fn held(
        &self,
        repository: &Repository,
        name: &str,
        version: &str,
    ) -> Result<Option<KeptVersion>, PackageReadingUnavailable> {
        let kept = self.kept(repository, name, version).await?;
        if kept.is_some() || repository.fetches_from().is_none() {
            return Ok(kept);
        }
        self.pull_through(repository, name, version).await?;
        self.kept(repository, name, version).await
    }

    async fn kept(
        &self,
        repository: &Repository,
        name: &str,
        version: &str,
    ) -> Result<Option<KeptVersion>, PackageReadingUnavailable> {
        self.versions
            .kept(repository.name(), name, version)
            .await
            .map_err(unavailable)
    }

    /// Holds the crate in the remote `repository` as its upstream's index lists it, once it matches
    /// the checksum listed; holds nothing when the index does not list it.
    async fn pull_through(
        &self,
        repository: &Repository,
        name: &str,
        version: &str,
    ) -> Result<(), PackageReadingUnavailable> {
        let Some(crate_name) = CrateName::published_as(name) else {
            return Ok(());
        };
        let index_file = self.index.index_file_in(repository, &crate_name).await?;
        let listed = index_file.and_then(|file| ListedCrate::listed_in(&file, name, version));
        let (Some(listed), Some(upstream)) = (listed, repository.fetches_from()) else {
            return Ok(());
        };
        let read = self.index.upstream.crate_file(upstream, &listed).await;
        record(&self.index.repositories, repository, read.is_ok()).await;
        let Some(content) = read.map_err(PullThroughFailed::from)? else {
            return Ok(());
        };
        self.hold(repository, listed, &content).await
    }

    async fn hold(
        &self,
        repository: &Repository,
        listed: ListedCrate,
        content: &[u8],
    ) -> Result<(), PackageReadingUnavailable> {
        let digest = digest_of(content);
        if digest.to_string() != format!("sha256:{}", listed.checksum) {
            return Err(PullThroughFailed::from(IntegrityRefused::Mismatch).into());
        }
        self.store
            .put(&digest, content)
            .await
            .map_err(unavailable)?;
        let held = HeldVersion {
            repository: repository.name().clone(),
            package: listed.name,
            version: listed.version,
            tarball: digest,
            integrity: listed.checksum,
            metadata: listed.line,
            published_by: PrincipalId::SYSTEM,
            tags: Vec::new(),
            published_at: listed.published_at,
        };
        match self.versions.hold(&held).await {
            Ok(()) | Err(PackageVersionsError::VersionTaken) => Ok(()),
            Err(PackageVersionsError::QuotaExceeded) => Err(PackageReadingUnavailable::PastQuota),
            Err(error) => Err(unavailable(error)),
        }
    }
}
