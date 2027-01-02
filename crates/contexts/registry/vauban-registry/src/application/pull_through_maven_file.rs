//! A file a remote Maven repository does not hold yet, read from its upstream as it streams,
//! checked against the strongest checksum its upstream offers beside it, and held.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::io::AsyncReadExt;
use tokio::sync::OwnedMutexGuard;
use vauban_identity_contract::PrincipalId;
use vauban_storage::contract::{BlobUploads, Digest};

use super::deploy_maven_file::Digesting;
use time::OffsetDateTime;

use super::port::{
    KeptUpstreamVersions, MavenFiles, MavenFilesError, MavenUpstream, MavenUpstreamError,
    RemoteMavenVersions, RemoteMavenVersionsError, Repositories,
};
use super::pull_through_package::record;
use crate::domain::{
    HeldMavenFile, ListedVersions, MavenChecksum, MavenCoordinates, Repository, RepositoryName,
    Upstream, versions_listed_in,
};

/// The checksums an upstream may offer beside a file, strongest first.
const STRONGEST_FIRST: [MavenChecksum; 4] = [
    MavenChecksum::Sha512,
    MavenChecksum::Sha256,
    MavenChecksum::Sha1,
    MavenChecksum::Md5,
];
/// How long what a remote kept of its upstream's versions answers before the upstream is read
/// again.
pub const VERSIONS_KEPT_FOR: time::Duration = time::Duration::minutes(10);
/// The longest a read of an upstream's metadata lasts.
const LONGEST_METADATA_READ: std::time::Duration = std::time::Duration::from_secs(3);
/// The most of an upstream's metadata read.
const LARGEST_METADATA_READ: u64 = 1 << 20;
/// The most of a checksum file read: a SHA-512 in hex, and the file name some tools write after it.
const LARGEST_CHECKSUM_READ: u64 = 1024;

/// Each file being pulled, by repository and path, and its lock.
type Pulling = Arc<Mutex<HashMap<(RepositoryName, String), Arc<tokio::sync::Mutex<()>>>>>;

/// The upstream a remote Maven repository pulls through from, one pull of a file at a time, and
/// the versions it keeps of its upstream's metadata.
pub struct MavenPullThrough<U, K> {
    pub upstream: U,
    pub kept_versions: K,
    pulling: Pulling,
}

impl<U: Clone, K: Clone> Clone for MavenPullThrough<U, K> {
    fn clone(&self) -> Self {
        Self {
            upstream: self.upstream.clone(),
            kept_versions: self.kept_versions.clone(),
            pulling: Arc::clone(&self.pulling),
        }
    }
}

impl<U, K> MavenPullThrough<U, K> {
    pub fn new(upstream: U, kept_versions: K) -> Self {
        Self {
            upstream,
            kept_versions,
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

impl<U: MavenUpstream, K: RemoteMavenVersions> MavenPullThrough<U, K> {
    /// The versions the remote `repository` answers its upstream lists for `group`'s `artifact`:
    /// those it kept while younger than the bound, else its upstream's read again and kept, or
    /// what it kept however old when its upstream fails it; none for a repository that is no
    /// remote, or a retired one.
    pub(super) async fn versions(
        &self,
        repositories: &impl Repositories,
        repository: &Repository,
        group: &str,
        artifact: &str,
    ) -> Result<Option<KeptUpstreamVersions>, MavenPullThroughFailed> {
        let Some(remote) = repository.fetches_from() else {
            return Ok(None);
        };
        let name = repository.name();
        let kept = self.kept_versions(name, group, artifact).await?;
        if kept.as_ref().is_some_and(is_fresh) {
            return Ok(kept);
        }
        let path = format!("{}/{artifact}/maven-metadata.xml", group.replace('.', "/"));
        let _turn = self.turn(name, &path).await;
        let kept = self.kept_versions(name, group, artifact).await?;
        if kept.as_ref().is_some_and(is_fresh) {
            return Ok(kept);
        }
        let read = tokio::time::timeout(LONGEST_METADATA_READ, self.listed(remote, &path)).await;
        record(repositories, repository, matches!(read, Ok(Ok(_)))).await;
        let listed = match read {
            Ok(Ok(listed)) => listed,
            Ok(Err(failed)) => return stale_or(kept, failed, name),
            Err(_) => return stale_or(kept, MavenPullThroughFailed::TimedOut, name),
        };
        if listed.dropped > 0 {
            tracing::warn!(repository = %name, dropped = listed.dropped, "an upstream lists versions that are not kept");
        }
        self.kept_versions
            .keep(name, group, artifact, &listed)
            .await
            .map_err(kept_error)?;
        self.kept_versions(name, group, artifact).await
    }

    /// The versions the metadata at `path` lists; none listed where the upstream holds none.
    async fn listed(
        &self,
        remote: &Upstream,
        path: &str,
    ) -> Result<ListedVersions, MavenPullThroughFailed> {
        let Some(blob) = self.upstream.file(remote, path).await? else {
            return Ok(ListedVersions {
                versions: Vec::new(),
                plugins: Vec::new(),
                last_updated: None,
                dropped: 0,
            });
        };
        let mut document = Vec::new();
        blob.content
            .take(LARGEST_METADATA_READ + 1)
            .read_to_end(&mut document)
            .await
            .map_err(|error| MavenUpstreamError::Failed(Box::new(error)))?;
        if document.len() as u64 > LARGEST_METADATA_READ {
            return Err(MavenPullThroughFailed::TooLarge);
        }
        versions_listed_in(&document).ok_or(MavenPullThroughFailed::NoMetadata)
    }

    async fn kept_versions(
        &self,
        repository: &RepositoryName,
        group: &str,
        artifact: &str,
    ) -> Result<Option<KeptUpstreamVersions>, MavenPullThroughFailed> {
        self.kept_versions
            .kept(repository, group, artifact)
            .await
            .map_err(kept_error)
    }
}

/// Forgets the artifacts an upstream listed no version of once what was read of them is older
/// than the bound; how many.
pub async fn forget_artifacts_upstreams_lack(
    kept: &impl RemoteMavenVersions,
) -> Result<u64, RemoteMavenVersionsError> {
    kept.forget_listing_none_read_before(OffsetDateTime::now_utc() - VERSIONS_KEPT_FOR)
        .await
}

/// What a remote kept of its upstream's versions, however old, when its upstream fails it.
fn stale_or(
    kept: Option<KeptUpstreamVersions>,
    failed: MavenPullThroughFailed,
    repository: &RepositoryName,
) -> Result<Option<KeptUpstreamVersions>, MavenPullThroughFailed> {
    let Some(kept) = kept else {
        return Err(failed);
    };
    tracing::warn!(repository = %repository, read_at = %kept.fetched_at, %failed, "an upstream's versions are served as last read");
    Ok(Some(kept))
}

fn is_fresh(kept: &KeptUpstreamVersions) -> bool {
    OffsetDateTime::now_utc() - kept.fetched_at < VERSIONS_KEPT_FOR
}

fn kept_error(error: impl std::error::Error + Send + Sync + 'static) -> MavenPullThroughFailed {
    MavenPullThroughFailed::Kept(Box::new(error))
}

/// What pulling a file through comes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PulledFile {
    Held,
    /// The repository fetches from no upstream, or its upstream holds no such file.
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
    #[error("the upstream's metadata is no Maven metadata")]
    NoMetadata,
    #[error("the upstream took longer than its metadata may")]
    TimedOut,
    #[error(
        "the repository has no room left within its quota for what it would hold of its upstream"
    )]
    PastQuota,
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
    let Some(remote) = repository.fetches_from() else {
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
        Err(MavenFilesError::QuotaExceeded) => Err(MavenPullThroughFailed::PastQuota),
        Err(other) => Err(kept(other)),
    }
}

/// Whether the file's digest by the strongest algorithm its upstream answers a checksum for
/// matches that checksum, the first word of the checksum file; the first failure when none is
/// answered and one failed.
async fn matched(
    upstream: &impl MavenUpstream,
    remote: &Upstream,
    path: &str,
    digest_by: impl Fn(MavenChecksum) -> String,
) -> Result<(), MavenPullThroughFailed> {
    let mut failed = None;
    for algorithm in STRONGEST_FIRST {
        let checksum_path = format!("{path}.{}", algorithm.extension());
        let blob = match upstream.file(remote, &checksum_path).await {
            Ok(Some(blob)) => blob,
            Ok(None) => continue,
            Err(error) => {
                failed = Some(match failed {
                    Some(kept) => longer_wait_of(kept, error),
                    None => error,
                });
                continue;
            }
        };
        let mut offered = String::new();
        blob.content
            .take(LARGEST_CHECKSUM_READ)
            .read_to_string(&mut offered)
            .await
            .map_err(|error| MavenUpstreamError::Failed(Box::new(error)))?;
        let offered = offered.split_whitespace().next().unwrap_or_default();
        return match offered.eq_ignore_ascii_case(&digest_by(algorithm)) {
            true => Ok(()),
            false => Err(MavenPullThroughFailed::Mismatch(algorithm.extension())),
        };
    }
    Err(failed.map_or(
        MavenPullThroughFailed::NoChecksum,
        MavenPullThroughFailed::Upstream,
    ))
}

/// Of two failures to read a checksum, a limit before any other, and of two limits the longer wait.
fn longer_wait_of(kept: MavenUpstreamError, other: MavenUpstreamError) -> MavenUpstreamError {
    match (kept, other) {
        (
            MavenUpstreamError::Limited { retry_after: one },
            MavenUpstreamError::Limited { retry_after: two },
        ) => MavenUpstreamError::Limited {
            retry_after: one.max(two),
        },
        (kept @ MavenUpstreamError::Limited { .. }, _) => kept,
        (_, other @ MavenUpstreamError::Limited { .. }) => other,
        (kept, _) => kept,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn forgets_a_file_once_its_pull_is_done() {
        let pull_through = MavenPullThrough::new((), ());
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
