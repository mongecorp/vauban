use std::sync::Arc;

use futures_util::FutureExt;
use tokio::sync::Semaphore;
use vauban_storage::contract::{BlobStore, BlobUploads, Digest};

use super::error::OciError;
use super::remote::{PullThrough, UpstreamDownloads};
use crate::application::port::{
    Manifests, ManifestsError, MissingManifests, NotFetched, Repositories, RepositoriesError,
};
use crate::domain::RepositoryName;
use crate::infrastructure::joined::Joined;

/// How many manifests are fetched at once, each with all it needs.
pub const FETCHED_AT_ONCE: usize = 4;

/// How many more may wait for their turn.
pub const MOST_WAITING: usize = 64;

/// Fetches from upstreams, each in a task of its own that whoever asks for the same manifest joins;
/// one that finds the manifest held by its turn asks the upstream nothing.
pub struct RemoteFetches<R, M, S> {
    remote: Arc<PullThrough<R, M, S>>,
    running: Joined<(String, String), Result<(), NotFetched>>,
    room: Arc<Semaphore>,
    /// A place for each fetch under way or waiting.
    places: Arc<Semaphore>,
}

impl<R, M, S> RemoteFetches<R, M, S> {
    pub fn new(repositories: R, manifests: M, store: Arc<S>, downloads: UpstreamDownloads) -> Self {
        Self {
            remote: Arc::new(PullThrough {
                repositories,
                manifests,
                store,
                downloads,
            }),
            running: Joined::default(),
            room: Arc::new(Semaphore::new(FETCHED_AT_ONCE)),
            places: Arc::new(Semaphore::new(FETCHED_AT_ONCE + MOST_WAITING)),
        }
    }
}

impl<R, M, S> RemoteFetches<R, M, S>
where
    R: Repositories,
    M: Manifests,
    S: BlobStore + 'static,
{
    /// Asks the upstream of `repository` what is attached to `digest`, and holds what it gives; one
    /// that fails to answer leaves everything as it is.
    pub async fn ask_again(
        &self,
        repository: &RepositoryName,
        digest: &Digest,
    ) -> Result<(), AskedAgainError> {
        let remote = &self.remote;
        let Some(found) = remote.repositories.find(repository).await? else {
            return Ok(());
        };
        let held = remote.manifests.media_type(repository, digest).await?;
        let (Some(upstream), Some(_)) = (found.fetches_from(), held) else {
            return Ok(());
        };
        if remote.keep_attachments(&found, upstream, digest).await {
            let forgotten = remote
                .manifests
                .forget_attachments_to_ask(repository, digest);
            forgotten.await?;
        }
        Ok(())
    }
}

/// Why what is held could not be read or written while an upstream was asked again.
#[derive(Debug, thiserror::Error)]
pub enum AskedAgainError {
    #[error(transparent)]
    Repositories(#[from] RepositoriesError),
    #[error(transparent)]
    Manifests(#[from] ManifestsError),
}

impl<R, M, S> MissingManifests for RemoteFetches<R, M, S>
where
    R: Repositories + 'static,
    M: Manifests + 'static,
    S: BlobStore + BlobUploads + 'static,
{
    fn fetch(
        &self,
        repository: &RepositoryName,
        digest: &Digest,
    ) -> impl Future<Output = Result<(), NotFetched>> + Send + 'static {
        let asked = (repository.to_string(), digest.to_string());
        let fetch = self.running.join(asked, || {
            let (remote, room) = (Arc::clone(&self.remote), Arc::clone(&self.room));
            let (repository, digest) = (repository.clone(), digest.clone());
            let place = Arc::clone(&self.places).try_acquire_owned();
            async move {
                let _place = place.map_err(|_| NotFetched::TooManyWaiting)?;
                let _turn = room.acquire_owned().await;
                fetched(&remote, &repository, &digest).await
            }
        });
        fetch.map(|ended| ended.unwrap_or(Err(NotFetched::NotGiven)))
    }
}

async fn fetched<R, M, S>(
    remote: &PullThrough<R, M, S>,
    repository: &RepositoryName,
    digest: &Digest,
) -> Result<(), NotFetched>
where
    R: Repositories,
    M: Manifests,
    S: BlobStore + BlobUploads + 'static,
{
    let found = remote.repositories.find(repository).await;
    let found = found.map_err(|error| not_fetched(repository, digest, &error))?;
    let Some((repository, upstream)) = found
        .as_ref()
        .and_then(|repository| Some((repository, repository.fetches_from()?)))
    else {
        return Err(NotFetched::NoUpstream);
    };
    let held = remote.manifests.media_type(repository.name(), digest).await;
    if held
        .map_err(|error| not_fetched(repository.name(), digest, &error))?
        .is_some()
    {
        return Ok(());
    }
    let pulled = remote.pull(repository, upstream, &digest.to_string()).await;
    pulled
        .map(|_| ())
        .map_err(|error: OciError| not_fetched(repository.name(), digest, &format!("{error:?}")))
}

fn not_fetched(
    repository: &RepositoryName,
    digest: &Digest,
    error: &impl std::fmt::Display,
) -> NotFetched {
    tracing::warn!(%repository, %digest, %error, "a manifest could not be fetched");
    NotFetched::NotGiven
}
