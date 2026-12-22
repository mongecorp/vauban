//! Pull-through: a remote repository fetches on a miss, and keeps the manifest with every layer.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use futures_util::future::{select, try_join_all};
use sha2::{Digest as _, Sha256};
use tokio::sync::{AcquireError, OwnedSemaphorePermit, Semaphore};
use vauban_storage::contract::{BlobStore, BlobStoreError, BlobUploads, Digest};

use vauban_policy_contract::Enforcement;

use super::Oci;
use super::error::OciError;
use super::manifests::{self, Arrival};
use crate::application::port::{
    AuditTrail, Manifests, Repositories, RepositoriesError, RepositoryAccess,
};
use crate::domain::{MOST_LISTED_MANIFESTS, Repository, TagName, Upstream, UpstreamOutcome};
use crate::infrastructure::joined::Joined;
use crate::infrastructure::upstream::{HttpUpstream, UpstreamError};

/// The upstreams blobs are downloaded from, a few at once however many pulls want them.
#[derive(Clone)]
pub struct UpstreamDownloads {
    upstream: HttpUpstream,
    places: Places,
    running: Joined<(String, Digest), Result<(), OciError>>,
}

impl UpstreamDownloads {
    pub fn new(upstream: HttpUpstream, at_once: usize) -> Self {
        Self {
            upstream,
            places: Places::new(at_once),
            running: Joined::default(),
        }
    }

    /// Keeps the blob under `digest` in `store`, joining whoever is downloading it from there.
    async fn keep<S: BlobStore + 'static>(
        &self,
        store: &Arc<S>,
        upstream: &Upstream,
        digest: &Digest,
    ) -> Result<(), OciError> {
        let asked = (upstream.to_string(), digest.clone());
        let kept = self.running.join(asked, || {
            let (downloads, store) = (self.clone(), Arc::clone(store));
            let (upstream, digest) = (upstream.clone(), digest.clone());
            async move { downloads.kept(store.as_ref(), &upstream, &digest).await }
        });
        kept.await.unwrap_or(Err(OciError::Unavailable))
    }

    async fn kept<S: BlobStore>(
        &self,
        store: &S,
        upstream: &Upstream,
        digest: &Digest,
    ) -> Result<(), OciError> {
        let is_stored = store.exists(digest).await.map_err(|error| {
            tracing::error!(%error, "the blob store failed a request");
            OciError::Unavailable
        })?;
        if is_stored {
            return Ok(());
        }
        let _place = self.places.taken_for(upstream.registry()).await;
        let blob = self
            .upstream
            .blob(upstream, &upstream.repository_for(""), digest)
            .await
            .map_err(unreachable)?
            .ok_or(OciError::ManifestBlobUnknown)?;
        let stored = store.put(digest, blob.content).await;
        stored.map(|_| ()).map_err(|error| match error {
            BlobStoreError::UnreadableContent(error) => {
                tracing::warn!(%error, %digest, "the upstream stopped in the middle of a blob");
                OciError::UpstreamUnreachable
            }
            error => {
                tracing::error!(%error, %digest, "a blob pulled through could not be kept");
                OciError::Unavailable
            }
        })
    }
}

/// The places downloads take: one kept for each upstream registry, so that a slow one never holds up
/// another, and the rest for whichever asks.
#[derive(Clone)]
struct Places {
    shared: Arc<Semaphore>,
    kept: Arc<Mutex<HashMap<String, Arc<Semaphore>>>>,
}

impl Places {
    /// As many as one upstream alone may take; each other one adds the place kept for it.
    fn new(at_once: usize) -> Self {
        Self {
            shared: Arc::new(Semaphore::new(at_once.saturating_sub(1))),
            kept: Arc::default(),
        }
    }

    async fn taken_for(&self, registry: &str) -> Result<OwnedSemaphorePermit, AcquireError> {
        let kept = {
            let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
            let place = kept
                .entry(registry.to_owned())
                .or_insert_with(|| Arc::new(Semaphore::new(1)));
            Arc::clone(place)
        };
        let either = select(
            Box::pin(kept.acquire_owned()),
            Box::pin(Arc::clone(&self.shared).acquire_owned()),
        );
        either.await.factor_first().0
    }
}

/// Fetches from the upstreams of remote repositories, and keeps what it fetched as a push would.
pub(super) struct PullThrough<R, M, S> {
    pub(super) repositories: R,
    pub(super) manifests: M,
    pub(super) store: Arc<S>,
    pub(super) downloads: UpstreamDownloads,
}

impl<R: Repositories, M: Manifests, S: BlobStore + 'static> PullThrough<R, M, S> {
    /// Fetches what `reference` names from the upstream, its layers first, then records it as a push
    /// would, and answers its digest. What an index lists is left to be asked for.
    pub(super) async fn pull(
        &self,
        repository: &Repository,
        upstream: &Upstream,
        reference: &str,
    ) -> Result<Digest, OciError> {
        let path = upstream.repository_for("");
        let answered = self
            .downloads
            .upstream
            .manifest(upstream, &path, reference)
            .await;
        let outcome = match answered {
            Ok(_) => UpstreamOutcome::Reached,
            Err(_) => UpstreamOutcome::Failed,
        };
        self.record(repository, outcome).await;
        let fetched = answered
            .map_err(unreachable)?
            .ok_or(OciError::ManifestUnknown)?;
        if let Ok(named) = reference.parse::<Digest>()
            && named.to_string() != digest_of(&fetched.bytes)
        {
            tracing::error!(%named, "the upstream served other bytes under a digest");
            return Err(OciError::Unavailable);
        }
        let document: serde_json::Value =
            serde_json::from_slice(&fetched.bytes).map_err(|_| OciError::ManifestInvalid)?;
        if listed(&document, &["manifests"], false).len() > MOST_LISTED_MANIFESTS {
            return Err(OciError::ManifestInvalid);
        }
        self.keep(repository).await?;
        let blobs = listed(&document, &["layers"], true);
        self.keep_blobs(repository, upstream, blobs).await?;
        let stored = manifests::store(
            &self.manifests,
            self.store.as_ref(),
            repository.name(),
            reference,
            &fetched.bytes,
            Some(&fetched.media_type),
            Arrival::PulledThrough,
        )
        .await?;
        Ok(stored.digest)
    }

    /// Keeps a repository first met below a remote, once something is pulled into it.
    async fn keep(&self, repository: &Repository) -> Result<(), OciError> {
        match self.repositories.create(repository).await {
            Ok(()) | Err(RepositoriesError::NameTaken(_)) => Ok(()),
            Err(error) => {
                tracing::error!(%error, "the repositories failed a request");
                Err(OciError::Unavailable)
            }
        }
    }

    /// Keeps what asking the upstream came to; failing to keep it never fails the pull.
    async fn record(&self, repository: &Repository, outcome: UpstreamOutcome) {
        if let Err(error) = self
            .repositories
            .record_upstream(repository.authority(), outcome)
            .await
        {
            tracing::warn!(%error, "what the upstream answered could not be recorded");
        }
    }

    /// Keeps every blob of a manifest, or fails with the first that cannot be had.
    async fn keep_blobs(
        &self,
        repository: &Repository,
        upstream: &Upstream,
        blobs: Vec<Digest>,
    ) -> Result<(), OciError> {
        let kept = blobs.iter().map(|digest| async move {
            self.downloads.keep(&self.store, upstream, digest).await?;
            let held = self.manifests.hold(repository.name(), digest).await;
            held.map_err(|error| {
                tracing::error!(%error, "the manifests failed a request");
                OciError::Unavailable
            })
        });
        try_join_all(kept).await.map(|_| ())
    }
}

/// The digests listed under `fields`, and the config's when `with_config`; malformed ones are skipped.
fn listed(document: &serde_json::Value, fields: &[&str], with_config: bool) -> Vec<Digest> {
    let config = with_config
        .then(|| document["config"]["digest"].as_str())
        .flatten();
    let entries = fields
        .iter()
        .filter_map(|field| document[*field].as_array())
        .flatten()
        .filter_map(|descriptor| descriptor["digest"].as_str());
    config
        .into_iter()
        .chain(entries)
        .filter_map(|digest| digest.parse().ok())
        .collect()
}

fn digest_of(bytes: &[u8]) -> String {
    let hex: String = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
}

fn unreachable(error: UpstreamError) -> OciError {
    tracing::warn!(%error, "the upstream could not answer");
    match error {
        UpstreamError::RateLimited { retry_after } => OciError::TooManyRequests(retry_after),
        UpstreamError::ManifestTooLarge => OciError::ManifestInvalid,
        _ => OciError::UpstreamUnreachable,
    }
}

/// After a remote answers `tag` from what it cached, checks in the background whether the
/// upstream has moved the tag since, and records it if so; the cached manifest stays.
pub(super) fn watch_tag<R, M, S, T, G, E>(
    oci: Arc<Oci<R, M, S, T, G, E>>,
    name: String,
    tag: String,
) where
    R: Repositories + 'static,
    M: Manifests + 'static,
    S: BlobStore + BlobUploads + 'static,
    T: AuditTrail + 'static,
    G: RepositoryAccess + 'static,
    E: Enforcement + 'static,
{
    tokio::spawn(async move {
        if let Err(error) = compare_with_upstream(&oci, &name, &tag).await {
            tracing::warn!(%error, %name, %tag, "an upstream tag could not be compared");
        }
    });
}

async fn compare_with_upstream<R, M, S, T, G, E>(
    oci: &Oci<R, M, S, T, G, E>,
    name: &str,
    tag: &str,
) -> Result<(), String>
where
    R: Repositories,
    M: Manifests,
    S: BlobStore + BlobUploads,
{
    let Ok(tag) = tag.parse::<TagName>() else {
        return Ok(());
    };
    let repository = oci
        .declared(name)
        .await
        .map_err(|error| format!("{error:?}"))?;
    let Some(upstream) = repository.upstream() else {
        return Ok(());
    };
    let cached = oci
        .manifests
        .tagged(repository.name(), &tag)
        .await
        .map_err(|error| error.to_string())?;
    let path = upstream.repository_for("");
    let current = oci
        .remote
        .downloads
        .upstream
        .tagged(upstream, &path, &tag.to_string())
        .await
        .map_err(|error| error.to_string())?;
    let (Some(cached), Some(current)) = (cached, current) else {
        return Ok(());
    };
    if cached == current {
        return Ok(());
    }
    tracing::warn!(%cached, upstream = %current, %tag, "the upstream moved a tag a remote pinned");
    oci.manifests
        .record_divergence(repository.name(), &tag, &cached, &current)
        .await
        .map_err(|error| error.to_string())
}
