//! The filesystem durable store: evaluation only, on a single replica (VFR-5).

use std::io;
use std::path::{Path, PathBuf};

use tokio::fs::{self, File};
use tokio::io::{AsyncRead, AsyncWriteExt};

use super::content::{read_up_to, verify_without_storing};
use crate::contract::Digest;
use crate::contract::{Blob, BlobStore, BlobStoreError, Stored, UploadId};
use crate::domain::ContentVerifier;

mod uploads;

const CHUNK: usize = 64 * 1024;

pub struct FilesystemBlobStore {
    root: PathBuf,
}

#[derive(Debug, thiserror::Error)]
pub enum FilesystemStoreError {
    #[error(
        "the filesystem durable store is for evaluation and runs on one replica; {replicas} are configured"
    )]
    MoreThanOneReplica { replicas: u32 },
    #[error("the store directory {path} cannot be prepared: {source}")]
    Unprepared { path: PathBuf, source: io::Error },
}

impl FilesystemBlobStore {
    pub async fn open(root: &Path, replicas: u32) -> Result<Self, FilesystemStoreError> {
        if replicas > 1 {
            return Err(FilesystemStoreError::MoreThanOneReplica { replicas });
        }
        let store = Self {
            root: root.to_owned(),
        };
        for directory in [store.blobs(), store.staging(), store.uploads()] {
            fs::create_dir_all(&directory).await.map_err(|source| {
                FilesystemStoreError::Unprepared {
                    path: directory,
                    source,
                }
            })?;
        }
        Ok(store)
    }

    fn blobs(&self) -> PathBuf {
        self.root.join("blobs").join("sha256")
    }

    fn staging(&self) -> PathBuf {
        self.root.join("staging")
    }

    fn uploads(&self) -> PathBuf {
        self.root.join("uploads")
    }

    fn upload_path(&self, upload: UploadId) -> PathBuf {
        self.uploads().join(upload.to_string())
    }

    fn path_of(&self, digest: &Digest) -> PathBuf {
        self.blobs().join(digest.encoded())
    }

    async fn write_verified(
        staged: &Path,
        digest: &Digest,
        mut content: impl AsyncRead + Unpin,
    ) -> Result<(), BlobStoreError> {
        let mut file = File::create(staged).await.map_err(unavailable)?;
        let mut verifier = ContentVerifier::new(digest);
        let mut buffer = Vec::with_capacity(CHUNK);
        loop {
            read_up_to(&mut content, &mut verifier, &mut buffer, CHUNK).await?;
            if buffer.is_empty() {
                break;
            }
            file.write_all(&buffer).await.map_err(unavailable)?;
        }
        verifier.finish()?;
        file.sync_all().await.map_err(unavailable)
    }

    async fn publish(&self, staged: &Path, digest: &Digest) -> Result<(), BlobStoreError> {
        fs::rename(staged, self.path_of(digest))
            .await
            .map_err(unavailable)?;
        File::open(self.blobs())
            .await
            .map_err(unavailable)?
            .sync_all()
            .await
            .map_err(unavailable)
    }
}

impl BlobStore for FilesystemBlobStore {
    async fn put(
        &self,
        digest: &Digest,
        content: impl AsyncRead + Unpin + Send,
    ) -> Result<Stored, BlobStoreError> {
        if self.exists(digest).await? {
            verify_without_storing(digest, content).await?;
            return Ok(Stored::AlreadyPresent);
        }
        let staged = self.staging().join(uuid::Uuid::now_v7().to_string());
        let written = Self::write_verified(&staged, digest, content).await;
        if written.is_err() {
            let _ = fs::remove_file(&staged).await;
        }
        written?;
        self.publish(&staged, digest).await?;
        Ok(Stored::Written)
    }

    async fn get(&self, digest: &Digest) -> Result<Option<Blob>, BlobStoreError> {
        match File::open(self.path_of(digest)).await {
            Ok(file) => Ok(Some(Blob {
                size: file.metadata().await.map_err(unavailable)?.len(),
                content: Box::pin(file),
            })),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(unavailable(error)),
        }
    }

    async fn exists(&self, digest: &Digest) -> Result<bool, BlobStoreError> {
        fs::try_exists(self.path_of(digest))
            .await
            .map_err(unavailable)
    }

    async fn delete(&self, digest: &Digest) -> Result<(), BlobStoreError> {
        match fs::remove_file(self.path_of(digest)).await {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(unavailable(error)),
            _ => Ok(()),
        }
    }
}

fn unavailable(error: io::Error) -> BlobStoreError {
    BlobStoreError::Unavailable(Box::new(error))
}
