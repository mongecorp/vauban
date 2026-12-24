use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use md5::Md5;
use sha1::Sha1;
use sha2::{Digest as _, Sha256, Sha512};
use time::OffsetDateTime;
use tokio::io::{AsyncRead, ReadBuf};
use vauban_identity_contract::{Action, Caller};
use vauban_storage::contract::{BlobUploads, Digest};

use super::port::{Access, MavenFiles, MavenFilesError, Repositories, RepositoryAccess};
use crate::domain::{
    FileChecksums, HeldMavenFile, KeptMavenFile, MavenChecksum, MavenCoordinates, Repository,
    RepositoryKind, RepositoryName,
};

/// The largest Maven file a repository takes, in bytes: distributions and fat jars pass npm's cap.
pub const LARGEST_MAVEN_FILE: u64 = 2 * 1024 * 1024 * 1024;

/// How long after a deploy its deployer's wrong checksum withdraws the file: Maven sends each
/// file's checksums right after it.
pub const WITHDRAWAL_WINDOW: time::Duration = time::Duration::minutes(10);

/// Maven files deployed into the repository that holds them, each by digest.
pub struct MavenDeployment<R, G, U, F> {
    pub repositories: R,
    pub access: G,
    pub uploads: Arc<U>,
    pub files: F,
    /// The largest file taken, in bytes.
    pub largest: u64,
    /// How long after a deploy its deployer's wrong checksum withdraws the file.
    pub withdrawal_window: time::Duration,
}

/// What a deploy the repository took comes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deployed {
    /// The file is held now.
    Held,
    /// The same bytes were already held under its coordinates, which nothing changes.
    AlreadyHeld,
}

#[derive(Debug, thiserror::Error)]
pub enum DeployRefused {
    #[error("no repository `{0}` is declared")]
    UnknownRepository(RepositoryName),
    #[error("the caller may not deploy to `{0}`")]
    NotPermitted(RepositoryName),
    #[error("`{0}` is retired")]
    Retired(RepositoryName),
    #[error("`{0}` is a virtual repository, which takes no deploy")]
    Virtual(RepositoryName),
    #[error("`{0}` is a remote repository, which takes no deploy")]
    Remote(RepositoryName),
    #[error("the file is already deployed with other bytes; a released file never changes")]
    Taken,
    #[error("the file would take its repository past its quota")]
    QuotaExceeded,
    #[error("the file is larger than a repository takes")]
    TooLarge,
    #[error("deploying is unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

#[derive(Debug, thiserror::Error)]
pub enum ChecksumRefused {
    #[error(transparent)]
    Refused(DeployRefused),
    #[error("no such file is deployed")]
    NotDeployed,
    #[error("the checksum does not match the file")]
    Mismatch,
    #[error("the checksum does not match the file its deployer just sent, which is withdrawn")]
    Withdrawn,
}

impl<R, G, U, F> MavenDeployment<R, G, U, F>
where
    R: Repositories,
    G: RepositoryAccess,
    U: BlobUploads,
    F: MavenFiles,
{
    /// Holds the file `body` carries under `coordinates`, its bytes stored by digest. A file
    /// already held takes again only its own bytes.
    pub async fn deploy(
        &self,
        caller: &Caller,
        repository: &RepositoryName,
        coordinates: MavenCoordinates,
        body: impl AsyncRead + Unpin + Send,
    ) -> Result<Deployed, DeployRefused> {
        let room = self.writable(caller, repository).await?;
        let kept = self.kept(repository, &coordinates).await?;
        if let Some(kept) = kept {
            return self.deployed_again(&kept, body).await;
        }
        let mut digesting = Digesting::new(body, room.min(self.largest));
        let upload = self.uploads.start().await.map_err(unavailable)?;
        let appended = self.uploads.append(upload, 0, &mut digesting).await;
        if let Err(error) = appended {
            let _ = self.uploads.cancel(upload).await;
            return Err(match digesting.is_crossed {
                true if room < self.largest => DeployRefused::QuotaExceeded,
                true => DeployRefused::TooLarge,
                false => unavailable(error),
            });
        }
        let (size, checksums) = digesting.digested();
        let digest: Digest = format!("sha256:{}", checksums.sha256)
            .parse()
            .map_err(unavailable)?;
        self.uploads
            .finish(upload, &digest)
            .await
            .map_err(unavailable)?;
        let held = HeldMavenFile {
            repository: repository.clone(),
            coordinates,
            digest,
            size,
            checksums,
            deployed_by: caller.principal(),
        };
        match self.files.hold(&held).await {
            Ok(()) => Ok(Deployed::Held),
            Err(MavenFilesError::Taken) => {
                let kept = self.kept(repository, &held.coordinates).await?;
                again(kept.as_ref(), &held.checksums)
            }
            Err(MavenFilesError::QuotaExceeded) => Err(DeployRefused::QuotaExceeded),
            Err(other) => Err(unavailable(other)),
        }
    }

    /// Checks the checksum `stated` for the file `coordinates` names. A wrong one from the file's
    /// deployer, within the window of its deploy, withdraws the file; any other is only refused.
    pub async fn verify(
        &self,
        caller: &Caller,
        repository: &RepositoryName,
        coordinates: &MavenCoordinates,
        algorithm: MavenChecksum,
        stated: Option<&str>,
    ) -> Result<(), ChecksumRefused> {
        self.writable(caller, repository)
            .await
            .map_err(ChecksumRefused::Refused)?;
        let kept = self
            .files
            .kept(repository, coordinates)
            .await
            .map_err(|error| ChecksumRefused::Refused(unavailable(error)))?;
        let Some(kept) = kept else {
            return Err(ChecksumRefused::NotDeployed);
        };
        if stated == Some(kept.checksums.by(algorithm)) {
            return Ok(());
        }
        let may_withdraw = stated.is_some()
            && kept.deployed_by == caller.principal()
            && OffsetDateTime::now_utc() - kept.deployed_at <= self.withdrawal_window;
        if !may_withdraw {
            return Err(ChecksumRefused::Mismatch);
        }
        let digest: Digest = format!("sha256:{}", kept.checksums.sha256)
            .parse()
            .map_err(|error| ChecksumRefused::Refused(unavailable(error)))?;
        self.files
            .withdraw(repository, coordinates, &digest)
            .await
            .map_err(|error| ChecksumRefused::Refused(unavailable(error)))?;
        Err(ChecksumRefused::Withdrawn)
    }

    /// Whether `caller` may deploy into `repository`.
    pub async fn may_deploy(
        &self,
        caller: &Caller,
        repository: &RepositoryName,
    ) -> Result<(), DeployRefused> {
        self.writable(caller, repository).await.map(|_| ())
    }

    async fn kept(
        &self,
        repository: &RepositoryName,
        coordinates: &MavenCoordinates,
    ) -> Result<Option<KeptMavenFile>, DeployRefused> {
        self.files
            .kept(repository, coordinates)
            .await
            .map_err(unavailable)
    }

    /// The bytes `body` carries, digested and never stored, against the file `kept` holds.
    async fn deployed_again(
        &self,
        kept: &KeptMavenFile,
        body: impl AsyncRead + Unpin + Send,
    ) -> Result<Deployed, DeployRefused> {
        let mut digesting = Digesting::new(body, self.largest);
        if let Err(error) = tokio::io::copy(&mut digesting, &mut tokio::io::sink()).await {
            return Err(match digesting.is_crossed {
                true => DeployRefused::Taken,
                false => unavailable(error),
            });
        }
        let (_, checksums) = digesting.digested();
        again(Some(kept), &checksums)
    }

    /// The bytes `repository` has room for, once the caller may write it.
    async fn writable(
        &self,
        caller: &Caller,
        repository: &RepositoryName,
    ) -> Result<u64, DeployRefused> {
        let Some(kept) = self
            .repositories
            .find(repository)
            .await
            .map_err(unavailable)?
        else {
            return Err(DeployRefused::UnknownRepository(repository.clone()));
        };
        match self.access.decide(caller, Action::Write, &kept).await {
            Access::Granted => {}
            Access::Refused => return Err(self.not_writable(caller, &kept).await),
            Access::Undecidable => return Err(unavailable(Undecidable)),
        }
        if kept.is_retired() {
            return Err(DeployRefused::Retired(repository.clone()));
        }
        if let Some(refused) = takes_no_deploy(&kept) {
            return Err(refused);
        }
        let Some(quota) = kept.rules().quota else {
            return Ok(u64::MAX);
        };
        let usage = self.files.usage(repository).await.map_err(unavailable)?;
        Ok(quota.saturating_sub(usage))
    }

    /// Why a caller who may not write `repository` may not deploy: that it takes no deploy at all,
    /// told only to one who may read it.
    async fn not_writable(&self, caller: &Caller, repository: &Repository) -> DeployRefused {
        let not_permitted = DeployRefused::NotPermitted(repository.name().clone());
        let Some(refused) = takes_no_deploy(repository) else {
            return not_permitted;
        };
        match self.access.decide(caller, Action::Read, repository).await {
            Access::Granted => refused,
            Access::Refused => not_permitted,
            Access::Undecidable => unavailable(Undecidable),
        }
    }
}

/// Why nobody may deploy to `repository`, whoever asks; none for a local one.
fn takes_no_deploy(repository: &Repository) -> Option<DeployRefused> {
    match repository.kind() {
        RepositoryKind::Local => None,
        RepositoryKind::Virtual => Some(DeployRefused::Virtual(repository.name().clone())),
        RepositoryKind::Remote => Some(DeployRefused::Remote(repository.name().clone())),
    }
}

/// A body read up to `limit` bytes, digested by each algorithm Maven checksums with.
pub(super) struct Digesting<B> {
    body: B,
    limit: u64,
    read: u64,
    pub(super) is_crossed: bool,
    sha1: Sha1,
    md5: Md5,
    sha256: Sha256,
    sha512: Sha512,
}

impl<B> Digesting<B> {
    pub(super) fn new(body: B, limit: u64) -> Self {
        Self {
            body,
            limit,
            read: 0,
            is_crossed: false,
            sha1: Sha1::new(),
            md5: Md5::new(),
            sha256: Sha256::new(),
            sha512: Sha512::new(),
        }
    }

    /// The bytes read, and their digests.
    pub(super) fn digested(self) -> (u64, FileChecksums) {
        let checksums = FileChecksums {
            sha1: hex(&self.sha1.finalize()),
            md5: hex(&self.md5.finalize()),
            sha256: hex(&self.sha256.finalize()),
            sha512: hex(&self.sha512.finalize()),
        };
        (self.read, checksums)
    }
}

impl<B: AsyncRead + Unpin> AsyncRead for Digesting<B> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        ready!(Pin::new(&mut self.body).poll_read(context, buffer))?;
        let this = self.get_mut();
        let read = &buffer.filled()[before..];
        if this.read + read.len() as u64 > this.limit {
            buffer.set_filled(before);
            this.is_crossed = true;
            return Poll::Ready(Err(io::Error::other("the file passes its limit")));
        }
        this.read += read.len() as u64;
        this.sha1.update(read);
        this.md5.update(read);
        this.sha256.update(read);
        this.sha512.update(read);
        Poll::Ready(Ok(()))
    }
}

/// A deploy of bytes digested as `checksums` under coordinates that hold `kept`, compared by the
/// SHA-256 the repository computed when it held them.
fn again(
    kept: Option<&KeptMavenFile>,
    checksums: &FileChecksums,
) -> Result<Deployed, DeployRefused> {
    match kept {
        Some(kept) if kept.checksums.sha256 == checksums.sha256 => Ok(Deployed::AlreadyHeld),
        _ => Err(DeployRefused::Taken),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[derive(Debug, thiserror::Error)]
#[error("the caller's access could not be decided")]
struct Undecidable;

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> DeployRefused {
    DeployRefused::Unavailable(Box::new(error))
}
