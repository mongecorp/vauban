//! What a remote npm repository reads from its upstream, and keeps: a package's document, and
//! each tarball asked for, checked against the integrity its upstream lists.

use std::collections::HashMap;
use std::time::Duration;

use time::OffsetDateTime;
use vauban_identity_contract::PrincipalId;
use vauban_storage::contract::BlobStore;

use super::DownloadPlaces;
use super::port::{
    KeptPackument, PackageUpstream, PackageUpstreamError, PackageVersions, PackageVersionsError,
    PackumentPart, Repositories, UpstreamPackuments,
};
use super::publish_package_version::digest_of;
use crate::domain::{
    HeldVersion, IntegrityRefused, Repository, RepositoryName, UpstreamIntegrity, UpstreamOutcome,
    UpstreamPackument,
};

/// How long a worker holds a claim on a refresh before another may take it over; longer than any
/// read of an upstream lasts.
const REFRESH_LEASE: Duration = Duration::from_secs(5 * 60);

/// The upstream a remote repository pulls through from, and the documents it keeps from it.
#[derive(Clone)]
pub struct PackagePullThrough<U, K> {
    pub upstream: U,
    pub packuments: K,
    /// How long a kept document answers before a worker is asked to read it again.
    pub refresh_after: Duration,
    /// The places reading its upstream takes: what is read is held in memory until it is kept.
    pub places: DownloadPlaces,
    /// The fewer places documents take first: one can be larger than most tarballs.
    pub document_places: DownloadPlaces,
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
    #[error(
        "the repository has no room left within its quota for what it would hold of its upstream"
    )]
    PastQuota,
    #[error("what the remote keeps cannot be read or written: {0}")]
    Kept(#[source] Box<dyn std::error::Error + Send + Sync>),
}

fn kept(error: impl std::error::Error + Send + Sync + 'static) -> PullThroughFailed {
    PullThroughFailed::Kept(Box::new(error))
}

impl<U: PackageUpstream, K: UpstreamPackuments> PackagePullThrough<U, K> {
    /// The upstream document of `package` the remote `repository` answers from: the one kept,
    /// a worker asked to read it again once it is older than the interval, else the one its
    /// upstream serves, kept; none for a repository that is not a remote or a package its
    /// upstream does not know. A retired remote answers from the one kept alone. A kept one may
    /// hold `part` alone.
    pub async fn packument(
        &self,
        repositories: &impl Repositories,
        repository: &Repository,
        package: &str,
        part: PackumentPart<'_>,
    ) -> Result<Option<KeptPackument>, PullThroughFailed> {
        if repository.upstream().is_none() {
            return Ok(None);
        }
        let name = repository.name();
        let kept_packument = self
            .packuments
            .kept(name, package, part)
            .await
            .map_err(kept)?;
        let Some(upstream) = repository.fetches_from() else {
            return Ok(kept_packument);
        };
        if let Some(kept_packument) = kept_packument {
            if kept_packument.fetched_at < OffsetDateTime::now_utc() - self.refresh_after {
                self.ask_refresh(repository, package).await;
            }
            return Ok(Some(kept_packument));
        }
        let _document_place = self.document_places.taken_for(upstream.registry()).await;
        let _place = self.places.taken_for(upstream.registry()).await;
        let read = self.upstream.packument(upstream, package).await;
        record(repositories, repository, read.is_ok()).await;
        warn_if_too_large(&read, name, package);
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
            .packument(
                repositories,
                repository,
                package,
                PackumentPart::Version(version),
            )
            .await?
            .and_then(|kept| kept.packument.version(version));
        let (Some(listed), Some(upstream)) = (listed, repository.fetches_from()) else {
            return Ok(PulledThrough::Unlisted);
        };
        let _place = self.places.taken_for(upstream.registry()).await;
        let read = self.upstream.tarball(upstream, &listed.tarball).await;
        let is_reached = matches!(read, Ok(_) | Err(PackageUpstreamError::OverBudget(_)));
        record(repositories, repository, is_reached).await;
        warn_if_too_large(&read, repository.name(), package);
        let Some(tarball) = read? else {
            return Ok(PulledThrough::Unlisted);
        };
        let integrity = listed.integrity.verify(&tarball)?;
        let digest = digest_of(&tarball);
        store.put(&digest, &tarball[..]).await.map_err(kept)?;
        let held = HeldVersion {
            repository: repository.name().clone(),
            package: package.to_owned(),
            version: listed.version,
            tarball: digest,
            integrity,
            metadata: serde_json::from_slice(&listed.metadata).map_err(kept)?,
            published_by: PrincipalId::SYSTEM,
            tags: Vec::new(),
            published_at: listed.published_at,
        };
        match versions.hold(&held).await {
            Ok(()) | Err(PackageVersionsError::VersionTaken) => Ok(PulledThrough::Held),
            Err(PackageVersionsError::QuotaExceeded) => Err(PullThroughFailed::PastQuota),
            Err(other) => Err(kept(other)),
        }
    }
}

impl<U: PackageUpstream, K: UpstreamPackuments> PackagePullThrough<U, K> {
    /// Reads `package`'s upstream document again for the remote `repository`, unless it is no
    /// longer stale or another worker is reading it: kept only if no newer one was kept since,
    /// and any held version its upstream now lists another integrity for recorded. Nothing is
    /// removed when its upstream no longer knows the package, and a failure leaves the kept
    /// document answering until the next interval.
    pub async fn refresh(
        &self,
        repositories: &impl Repositories,
        versions: &impl PackageVersions,
        repository: &Repository,
        package: &str,
    ) -> Result<(), PullThroughFailed> {
        let Some(upstream) = repository.fetches_from() else {
            return Ok(());
        };
        let name = repository.name();
        let claimed = self
            .packuments
            .claim_refresh(name, package, self.refresh_after, REFRESH_LEASE)
            .await
            .map_err(kept)?;
        let Some(claimed) = claimed else {
            return Ok(());
        };
        let read = self.upstream.packument(upstream, package).await;
        record(repositories, repository, read.is_ok()).await;
        let packument = match read {
            Ok(Some(packument)) => packument,
            Ok(None) => return self.released(name, package).await,
            Err(error) => {
                tracing::warn!(%error, repository = %name, package, "a remote's upstream document could not be read again");
                return self.released(name, package).await;
            }
        };
        self.packuments
            .refreshed(name, package, &packument, claimed)
            .await
            .map_err(kept)?;
        self.record_divergences(versions, name, package, &packument)
            .await
    }

    async fn released(
        &self,
        name: &RepositoryName,
        package: &str,
    ) -> Result<(), PullThroughFailed> {
        self.packuments
            .release_refresh(name, package)
            .await
            .map_err(kept)
    }

    /// Records each held version `packument` lists with a sha512 other than the one held.
    async fn record_divergences(
        &self,
        versions: &impl PackageVersions,
        name: &RepositoryName,
        package: &str,
        packument: &UpstreamPackument,
    ) -> Result<(), PullThroughFailed> {
        let listed: HashMap<String, UpstreamIntegrity> = packument
            .versions()
            .into_iter()
            .map(|listed| (listed.version, listed.integrity))
            .collect();
        for held in versions.of(name, package).await.map_err(kept)? {
            let listed = listed
                .get(&held.version)
                .and_then(UpstreamIntegrity::sha512);
            let Some(listed) = listed.filter(|listed| *listed != held.integrity) else {
                continue;
            };
            tracing::warn!(repository = %name, package, version = %held.version, "an upstream lists another integrity for a version held");
            self.packuments
                .record_divergence(name, package, &held.version, &listed)
                .await
                .map_err(kept)?;
        }
        Ok(())
    }

    /// Asks a worker to read `package`'s document again; failing to ask never fails the read.
    async fn ask_refresh(&self, repository: &Repository, package: &str) {
        let asked = self
            .packuments
            .ask_refresh(repository.name(), package, self.refresh_after)
            .await;
        if let Err(error) = asked {
            tracing::warn!(%error, "a refresh of a remote's upstream document could not be asked");
        }
    }
}

/// Tells the operator which package can never be pulled through, and why.
fn warn_if_too_large<T>(
    read: &Result<T, PackageUpstreamError>,
    name: &RepositoryName,
    package: &str,
) {
    if let Err(error @ PackageUpstreamError::TooLarge { .. }) = read {
        tracing::warn!(%error, repository = %name, package, "a package is too large to pull through");
    }
}

/// Keeps whether its upstream answered; failing to keep it never fails the read.
pub(super) async fn record(
    repositories: &impl Repositories,
    repository: &Repository,
    is_reached: bool,
) {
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
