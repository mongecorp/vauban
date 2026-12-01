//! Custody: the durable store, with every blob it holds recorded for reference counting.

use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

use sqlx::PgPool;
use tokio::io::{AsyncRead, ReadBuf};

use crate::contract::{
    Blob, BlobStore, BlobStoreError, BlobUploads, Digest, Stored, UploadError, UploadId,
};

pub struct Custody<S> {
    store: S,
    pool: PgPool,
}

impl<S> Custody<S> {
    pub fn new(store: S, pool: PgPool) -> Self {
        Self { store, pool }
    }

    /// Records a durable blob and its size when known; one already unreferenced starts its grace
    /// window again.
    async fn record(&self, digest: &Digest, size: Option<u64>) -> Result<(), BlobStoreError> {
        let digest = digest.to_string();
        let size = size.and_then(|size| i64::try_from(size).ok());
        sqlx::query!(
            "INSERT INTO blob (digest, size) VALUES ($1, $2)
             ON CONFLICT (digest) DO UPDATE SET
               size = COALESCE(blob.size, EXCLUDED.size),
               unreferenced_since = CASE
                 WHEN blob.reference_count = 0 AND NOT blob.is_deleting THEN now()
                 ELSE blob.unreferenced_since
               END",
            digest,
            size,
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        let is_deleting =
            sqlx::query_scalar!("SELECT is_deleting FROM blob WHERE digest = $1", digest)
                .fetch_one(&self.pool)
                .await
                .map_err(unavailable)?;
        if is_deleting {
            return Err(BlobStoreError::Unavailable(
                "the blob is being collected; push it again once collection ends".into(),
            ));
        }
        Ok(())
    }
}

/// Content that counts the bytes read from it.
struct Counted<'a, R> {
    content: R,
    read: &'a AtomicU64,
}

impl<R: AsyncRead + Unpin> AsyncRead for Counted<'_, R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buffer.filled().len();
        let polled = Pin::new(&mut self.content).poll_read(context, buffer);
        let read = (buffer.filled().len() - before) as u64;
        self.read.fetch_add(read, Ordering::Relaxed);
        polled
    }
}

fn unavailable(error: sqlx::Error) -> BlobStoreError {
    BlobStoreError::Unavailable(Box::new(error))
}

impl<S: BlobStore> BlobStore for Custody<S> {
    async fn put(
        &self,
        digest: &Digest,
        content: impl AsyncRead + Unpin + Send,
    ) -> Result<Stored, BlobStoreError> {
        let read = AtomicU64::new(0);
        let stored = self
            .store
            .put(
                digest,
                Counted {
                    content,
                    read: &read,
                },
            )
            .await?;
        let size = (stored == Stored::Written).then(|| read.load(Ordering::Relaxed));
        self.record(digest, size).await?;
        Ok(stored)
    }

    async fn get(&self, digest: &Digest) -> Result<Option<Blob>, BlobStoreError> {
        self.store.get(digest).await
    }

    async fn exists(&self, digest: &Digest) -> Result<bool, BlobStoreError> {
        self.store.exists(digest).await
    }

    async fn delete(&self, digest: &Digest) -> Result<(), BlobStoreError> {
        self.store.delete(digest).await
    }
}

impl<S: BlobStore + BlobUploads> BlobUploads for Custody<S> {
    async fn start(&self) -> Result<UploadId, UploadError> {
        self.store.start().await
    }

    async fn append(
        &self,
        upload: UploadId,
        offset: u64,
        content: impl AsyncRead + Unpin + Send,
    ) -> Result<u64, UploadError> {
        self.store.append(upload, offset, content).await
    }

    async fn received(&self, upload: UploadId) -> Result<u64, UploadError> {
        self.store.received(upload).await
    }

    async fn finish(&self, upload: UploadId, digest: &Digest) -> Result<Stored, UploadError> {
        let size = self.store.received(upload).await?;
        let stored = self.store.finish(upload, digest).await?;
        self.record(digest, Some(size)).await?;
        Ok(stored)
    }

    async fn cancel(&self, upload: UploadId) -> Result<(), UploadError> {
        self.store.cancel(upload).await
    }
}
