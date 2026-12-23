//! A file a remote Maven repository does not hold yet, read from its upstream as it streams,
//! checked against the strongest checksum its upstream offers beside it, and held.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::io::AsyncReadExt;
use tokio::sync::OwnedMutexGuard;
use vauban_identity_contract::PrincipalId;
use vauban_storage::contract::{BlobUploads, Digest};

use super::deploy_maven_file::Digesting;
use super::port::{MavenFiles, MavenFilesError, MavenUpstream, MavenUpstreamError};
use crate::domain::{HeldMavenFile, MavenChecksum, MavenCoordinates, Repository, RepositoryName};

/// The checksums an upstream may offer beside a file, strongest first.
const STRONGEST_FIRST: [MavenChecksum; 4] = [
    MavenChecksum::Sha512,
    MavenChecksum::Sha256,
    MavenChecksum::Sha1,
    MavenChecksum::Md5,
];
/// The most of a checksum file read: a SHA-512 in hex, and the file name some tools write after it.
const LARGEST_CHECKSUM_READ: u64 = 1024;

/// Each file being pulled, by repository and path, and its lock.
type Pulling = Arc<Mutex<HashMap<(RepositoryName, String), Arc<tokio::sync::Mutex<()>>>>>;

/// The upstream a remote Maven repository pulls through from, one pull of a file at a time.
pub struct MavenPullThrough<U> {
    pub upstream: U,
    pulling: Pulling,
}

impl<U: Clone> Clone for MavenPullThrough<U> {
    fn clone(&self) -> Self {
        Self {
            upstream: self.upstream.clone(),
            pulling: Arc::clone(&self.pulling),
        }
    }
}

impl<U> MavenPullThrough<U> {
    pub fn new(upstream: U) -> Self {
        Self {
            upstream,
            pulling: Arc::default(),
        }
    }

    /// The turn to pull the file at `path` into `repository`, once whoever holds it is done.
    pub(super) async fn turn(&self, repository: &RepositoryName, path: &str) -> PullTurn {
        let key = (repository.clone(), path.to_owned());
        let file = Arc::clone(
            self.pulling
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(key.clone())
                .or_default(),
        );
        PullTurn {
            _held: file.lock_owned().await,
            pulling: Arc::clone(&self.pulling),
            key,
        }
    }
}

/// What holds a file's lock while its last turn ends: the map, and that turn's guard.
const HELD_BY_THE_MAP_AND_THIS_TURN: usize = 2;

/// A turn at pulling one file through; the file is forgotten once nobody waits for it.
pub(super) struct PullTurn {
    _held: OwnedMutexGuard<()>,
    pulling: Pulling,
    key: (RepositoryName, String),
}

impl Drop for PullTurn {
    fn drop(&mut self) {
        let mut pulling = self.pulling.lock().unwrap_or_else(PoisonError::into_inner);
        if pulling
            .get(&self.key)
            .is_some_and(|file| Arc::strong_count(file) == HELD_BY_THE_MAP_AND_THIS_TURN)
        {
            pulling.remove(&self.key);
        }
    }
}

/// What pulling a file through comes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PulledFile {
    Held,
    /// The repository has no upstream, or its upstream holds no such file.
    NotUpstream,
}

#[derive(Debug, thiserror::Error)]
pub enum MavenPullThroughFailed {
    #[error(transparent)]
    Upstream(#[from] MavenUpstreamError),
    #[error("the upstream offers no checksum beside the file")]
    NoChecksum,
    #[error("the file does not match the {0} checksum its upstream offers")]
    Mismatch(&'static str),
    #[error("the file is larger than a repository takes")]
    TooLarge,
    #[error("what the remote keeps cannot be read or written: {0}")]
    Kept(#[source] Box<dyn std::error::Error + Send + Sync>),
}

fn kept(error: impl std::error::Error + Send + Sync + 'static) -> MavenPullThroughFailed {
    MavenPullThroughFailed::Kept(Box::new(error))
}

/// Holds the file `coordinates` names in the remote `repository` as its upstream serves it, up to
/// `largest` bytes, once it matches the strongest checksum offered beside it.
pub async fn pull_through(
    upstream: &impl MavenUpstream,
    uploads: &impl BlobUploads,
    files: &impl MavenFiles,
    repository: &Repository,
    coordinates: &MavenCoordinates,
    largest: u64,
) -> Result<PulledFile, MavenPullThroughFailed> {
    let Some(remote) = repository.upstream() else {
        return Ok(PulledFile::NotUpstream);
    };
    let path = coordinates.path();
    let Some(blob) = upstream.file(remote, &path).await? else {
        return Ok(PulledFile::NotUpstream);
    };
    let mut digesting = Digesting::new(blob.content, largest);
    let upload = uploads.start().await.map_err(kept)?;
    if let Err(error) = uploads.append(upload, 0, &mut digesting).await {
        let _ = uploads.cancel(upload).await;
        return Err(match digesting.is_crossed {
            true => MavenPullThroughFailed::TooLarge,
            false => kept(error),
        });
    }
    let (size, checksums) = digesting.digested();
    if let Err(refused) = matched(upstream, remote, &path, |algorithm| {
        checksums.by(algorithm).to_owned()
    })
    .await
    {
        let _ = uploads.cancel(upload).await;
        return Err(refused);
    }
    let digest: Digest = format!("sha256:{}", checksums.sha256)
        .parse()
        .map_err(kept)?;
    uploads.finish(upload, &digest).await.map_err(kept)?;
    let held = HeldMavenFile {
        repository: repository.name().clone(),
        coordinates: coordinates.clone(),
        digest,
        size,
        checksums,
        deployed_by: PrincipalId::SYSTEM,
    };
    match files.hold(&held).await {
        Ok(()) | Err(MavenFilesError::Taken) => Ok(PulledFile::Held),
        Err(other) => Err(kept(other)),
    }
}

/// Whether the file's digest by the strongest algorithm its upstream offers a checksum for
/// matches that checksum, the first word of the checksum file.
async fn matched(
    upstream: &impl MavenUpstream,
    remote: &crate::domain::Upstream,
    path: &str,
    digest_by: impl Fn(MavenChecksum) -> String,
) -> Result<(), MavenPullThroughFailed> {
    for algorithm in STRONGEST_FIRST {
        let checksum_path = format!("{path}.{}", algorithm.extension());
        let Some(blob) = upstream.file(remote, &checksum_path).await? else {
            continue;
        };
        let mut offered = String::new();
        blob.content
            .take(LARGEST_CHECKSUM_READ)
            .read_to_string(&mut offered)
            .await
            .map_err(|error| MavenUpstreamError(Box::new(error)))?;
        let offered = offered.split_whitespace().next().unwrap_or_default();
        return match offered.eq_ignore_ascii_case(&digest_by(algorithm)) {
            true => Ok(()),
            false => Err(MavenPullThroughFailed::Mismatch(algorithm.extension())),
        };
    }
    Err(MavenPullThroughFailed::NoChecksum)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn forgets_a_file_once_its_pull_is_done() {
        let pull_through = MavenPullThrough::new(());
        let central: RepositoryName = "central".parse().expect("a repository name");

        drop(
            pull_through
                .turn(&central, "com/acme/app/1.0/app-1.0.jar")
                .await,
        );

        assert!(
            pull_through
                .pulling
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty()
        );
    }
}
