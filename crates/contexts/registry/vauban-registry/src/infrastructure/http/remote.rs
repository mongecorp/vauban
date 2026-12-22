//! Pull-through: a remote repository fetches on a miss, and keeps the manifest with every layer.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use sha2::{Digest as _, Sha256};
use vauban_identity_contract::PrincipalId;
use vauban_storage::contract::{BlobStore, BlobStoreError, BlobUploads, Digest};

use vauban_policy_contract::Enforcement;

use super::error::OciError;
use super::{Oci, manifests};
use crate::application::port::{
    AuditTrail, Manifests, Repositories, RepositoriesError, RepositoryAccess,
};
use crate::domain::{
    DEEPEST_INDEX, MOST_LISTED_MANIFESTS, Repository, TagName, Upstream, UpstreamOutcome,
};
use crate::infrastructure::upstream::{HttpUpstream, UpstreamError};

/// Fetches from the upstreams of remote repositories, and keeps what it fetched as a push would.
pub(super) struct PullThrough<R, M, S> {
    pub(super) repositories: R,
    pub(super) manifests: M,
    pub(super) store: Arc<S>,
    pub(super) upstream: HttpUpstream,
}

impl<R: Repositories, M: Manifests, S: BlobStore + BlobUploads> PullThrough<R, M, S> {
    /// Fetches what `reference` names from the upstream, layers and platform manifests first,
    /// then records it as a push would, and answers its digest.
    pub(super) async fn pull(
        &self,
        repository: &Repository,
        upstream: &Upstream,
        reference: &str,
    ) -> Result<Digest, OciError> {
        self.pull_at(repository, upstream, reference, 1, &mut 0)
            .await
    }

    /// [`Self::pull`] of a manifest `depth` indexes below the one asked for, itself counted, with
    /// `fetched_below` manifests fetched below that one so far.
    fn pull_at<'a>(
        &'a self,
        repository: &'a Repository,
        upstream: &'a Upstream,
        reference: &'a str,
        depth: usize,
        fetched_below: &'a mut usize,
    ) -> Pin<Box<dyn Future<Output = Result<Digest, OciError>> + Send + 'a>> {
        Box::pin(async move {
            let path = upstream.repository_for("");
            let answered = self.upstream.manifest(upstream, &path, reference).await;
            let outcome = match answered {
                Ok(_) => UpstreamOutcome::Reached,
                Err(_) => UpstreamOutcome::Failed,
            };
            self.record(repository, outcome).await;
            let fetched = answered
                .map_err(unreachable)?
                .ok_or(OciError::ManifestUnknown)?;
            let document: serde_json::Value =
                serde_json::from_slice(&fetched.bytes).map_err(|_| OciError::ManifestInvalid)?;
            self.keep(repository).await?;
            for blob in listed(&document, &["layers"], true) {
                self.keep_blob(repository, upstream, &path, &blob).await?;
            }
            for child in listed(&document, &["manifests"], false) {
                *fetched_below += 1;
                if depth == DEEPEST_INDEX || *fetched_below > MOST_LISTED_MANIFESTS {
                    return Err(OciError::ManifestInvalid);
                }
                let child = child.to_string();
                self.pull_at(repository, upstream, &child, depth + 1, fetched_below)
                    .await?;
            }
            if let Ok(named) = reference.parse::<Digest>()
                && named.to_string() != digest_of(&fetched.bytes)
            {
                tracing::error!(%named, "the upstream served other bytes under a digest");
                return Err(OciError::Unavailable);
            }
            let stored = manifests::store(
                &self.manifests,
                self.store.as_ref(),
                repository.name(),
                reference,
                &fetched.bytes,
                Some(&fetched.media_type),
                PrincipalId::SYSTEM,
            )
            .await?;
            Ok(stored.digest)
        })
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

    async fn keep_blob(
        &self,
        repository: &Repository,
        upstream: &Upstream,
        path: &str,
        digest: &Digest,
    ) -> Result<(), OciError> {
        let is_stored = self.store.exists(digest).await.map_err(|error| {
            tracing::error!(%error, "the blob store failed a request");
            OciError::Unavailable
        })?;
        if !is_stored {
            self.fetch_blob(upstream, path, digest).await?;
        }
        self.manifests
            .hold(repository.name(), digest)
            .await
            .map_err(|error| {
                tracing::error!(%error, "the manifests failed a request");
                OciError::Unavailable
            })
    }

    async fn fetch_blob(
        &self,
        upstream: &Upstream,
        path: &str,
        digest: &Digest,
    ) -> Result<(), OciError> {
        let blob = self
            .upstream
            .blob(upstream, path, digest)
            .await
            .map_err(unreachable)?
            .ok_or(OciError::ManifestBlobUnknown)?;
        self.store
            .put(digest, blob.content)
            .await
            .map_err(|error| match error {
                BlobStoreError::UnreadableContent(error) => {
                    tracing::warn!(%error, %digest, "the upstream stopped in the middle of a blob");
                    OciError::UpstreamUnreachable
                }
                error => {
                    tracing::error!(%error, %digest, "a blob pulled through could not be kept");
                    OciError::Unavailable
                }
            })?;
        Ok(())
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
