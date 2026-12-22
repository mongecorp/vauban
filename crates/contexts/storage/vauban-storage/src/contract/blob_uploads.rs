use std::fmt;
use std::future::Future;
use std::str::FromStr;

use tokio::io::AsyncRead;

use super::{BlobStoreError, Digest, Stored};

/// An upload in progress: bytes received in order, kept until they are finished into a blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UploadId(uuid::Uuid);

impl UploadId {
    pub fn new() -> Self {
        Self(uuid::Uuid::now_v7())
    }

    pub fn as_uuid(&self) -> uuid::Uuid {
        self.0
    }

    pub fn from_uuid(id: uuid::Uuid) -> Self {
        Self(id)
    }
}

impl Default for UploadId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for UploadId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl FromStr for UploadId {
    type Err = UploadError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        text.parse()
            .map(Self)
            .map_err(|_| UploadError::UnknownUpload)
    }
}

/// Blob uploads that any replica can continue, finished only when the bytes match their digest.
pub trait BlobUploads: Send + Sync {
    fn start(&self) -> impl Future<Output = Result<UploadId, UploadError>> + Send;

    /// Appends at `offset`, which must be the number of bytes received so far; returns the new count.
    fn append(
        &self,
        upload: UploadId,
        offset: u64,
        content: impl AsyncRead + Unpin + Send,
    ) -> impl Future<Output = Result<u64, UploadError>> + Send;

    fn received(&self, upload: UploadId) -> impl Future<Output = Result<u64, UploadError>> + Send;

    /// Stores the received bytes as the blob `digest` and ends the upload.
    fn finish(
        &self,
        upload: UploadId,
        digest: &Digest,
    ) -> impl Future<Output = Result<Stored, UploadError>> + Send;

    fn cancel(&self, upload: UploadId) -> impl Future<Output = Result<(), UploadError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum UploadError {
    #[error("no such upload")]
    UnknownUpload,
    #[error("the upload expects bytes from offset {expected}")]
    OutOfOrder { expected: u64 },
    #[error(transparent)]
    Store(#[from] BlobStoreError),
}
