//! Custody: the durable store, with every blob it holds recorded for reference counting.

use sqlx::PgPool;
use tokio::io::AsyncRead;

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

    /// Records a durable blob; one already unreferenced starts its grace window again.
    async fn record(&self, digest: &Digest) -> Result<(), BlobStoreError> {
        let digest = digest.to_string();
        sqlx::query!(
            "INSERT INTO blob (digest) VALUES ($1)
             ON CONFLICT (digest) DO UPDATE SET unreferenced_since = now()
             WHERE blob.reference_count = 0 AND NOT blob.is_deleting",
            digest,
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

fn unavailable(error: sqlx::Error) -> BlobStoreError {
    BlobStoreError::Unavailable(Box::new(error))
}

impl<S: BlobStore> BlobStore for Custody<S> {
    async fn put(
        &self,
        digest: &Digest,
        content: impl AsyncRead + Unpin + Send,
    ) -> Result<Stored, BlobStoreError> {
        let stored = self.store.put(digest, content).await?;
        self.record(digest).await?;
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
        let stored = self.store.finish(upload, digest).await?;
        self.record(digest).await?;
        Ok(stored)
    }

    async fn cancel(&self, upload: UploadId) -> Result<(), UploadError> {
        self.store.cancel(upload).await
    }
}
