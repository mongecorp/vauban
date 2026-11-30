use std::future::Future;
use std::io;
use std::pin::Pin;

use tokio::io::AsyncRead;

use crate::domain::{Digest, DigestMismatch};

pub type BlobContent = Pin<Box<dyn AsyncRead + Send>>;

pub struct Blob {
    pub size: u64,
    pub content: BlobContent,
}

/// The durable store: the system of record for blob bytes, addressed by digest (VFR-5).
pub trait BlobStore: Send + Sync {
    /// Returns once the bytes are durable. Bytes that do not hash to `digest` are never stored.
    fn put(
        &self,
        digest: &Digest,
        content: impl AsyncRead + Unpin + Send,
    ) -> impl Future<Output = Result<Stored, BlobStoreError>> + Send;

    fn get(
        &self,
        digest: &Digest,
    ) -> impl Future<Output = Result<Option<Blob>, BlobStoreError>> + Send;

    fn exists(&self, digest: &Digest) -> impl Future<Output = Result<bool, BlobStoreError>> + Send;

    /// Deleting a blob that is not stored succeeds.
    fn delete(&self, digest: &Digest) -> impl Future<Output = Result<(), BlobStoreError>> + Send;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stored {
    Written,
    AlreadyPresent,
}

#[derive(Debug, thiserror::Error)]
pub enum BlobStoreError {
    #[error(transparent)]
    DigestMismatch(#[from] DigestMismatch),
    #[error("the content could not be read: {0}")]
    UnreadableContent(#[source] io::Error),
    #[error("the durable store is unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}
