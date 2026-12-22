use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use futures_util::FutureExt;
use futures_util::future::{BoxFuture, Shared};
use tokio::sync::Semaphore;
use vauban_storage::contract::{BlobStore, BlobUploads, Digest};

use super::error::OciError;
use super::remote::PullThrough;
use crate::application::port::{Manifests, MissingManifests, NotFetched, Repositories};
use crate::domain::RepositoryName;
use crate::infrastructure::upstream::HttpUpstream;

/// How many manifests are fetched at once, each with all it needs.
const FETCHED_AT_ONCE: usize = 4;

type Asked = (String, String);
type Fetch = Shared<BoxFuture<'static, Result<(), NotFetched>>>;

/// Fetches from upstreams, each in a task of its own that whoever asks for the same manifest joins.
pub struct RemoteFetches<R, M, S> {
    remote: Arc<PullThrough<R, M, S>>,
    running: Arc<Mutex<HashMap<Asked, Fetch>>>,
    room: Arc<Semaphore>,
}

impl<R, M, S> RemoteFetches<R, M, S> {
    pub fn new(repositories: R, manifests: M, store: Arc<S>, upstream: HttpUpstream) -> Self {
        Self {
            remote: Arc::new(PullThrough {
                repositories,
                manifests,
                store,
                upstream,
            }),
            running: Arc::default(),
            room: Arc::new(Semaphore::new(FETCHED_AT_ONCE)),
        }
    }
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
        let mut running = lock(&self.running);
        if let Some(fetch) = running.get(&asked) {
            return fetch.clone();
        }
        let ended = Ended {
            running: Arc::clone(&self.running),
            asked: asked.clone(),
        };
        let (remote, room) = (Arc::clone(&self.remote), Arc::clone(&self.room));
        let (repository, digest) = (repository.clone(), digest.clone());
        let task = tokio::spawn(async move {
            let _ended = ended;
            let _place = room.acquire_owned().await;
            fetched(&remote, &repository, &digest).await
        });
        let fetch = task
            .map(|ended| ended.unwrap_or(Err(NotFetched::NotGiven)))
            .boxed()
            .shared();
        running.insert(asked, fetch.clone());
        fetch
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
    S: BlobStore + BlobUploads,
{
    let found = remote.repositories.find(repository).await;
    let found = found.map_err(|error| not_fetched(repository, digest, &error))?;
    let Some((repository, upstream)) = found
        .as_ref()
        .and_then(|repository| Some((repository, repository.upstream()?)))
    else {
        return Err(NotFetched::NoUpstream);
    };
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

/// Forgets a fetch once its task ends, however it does.
struct Ended {
    running: Arc<Mutex<HashMap<Asked, Fetch>>>,
    asked: Asked,
}

impl Drop for Ended {
    fn drop(&mut self) {
        lock(&self.running).remove(&self.asked);
    }
}

fn lock(running: &Mutex<HashMap<Asked, Fetch>>) -> MutexGuard<'_, HashMap<Asked, Fetch>> {
    running.lock().unwrap_or_else(PoisonError::into_inner)
}
