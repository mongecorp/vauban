//! Blobs and uploads held in memory, through the storage context's published contract.

use std::collections::HashMap;
use std::sync::Mutex;

use tokio::io::{AsyncRead, AsyncReadExt};
use vauban_storage::contract::{
    Blob, BlobStore, BlobStoreError, BlobUploads, Digest, DigestMismatch, Stored, UploadError,
    UploadId,
};

/// Records each durable blob as custody does, so manifests can count it.
pub struct MemoryStore {
    blobs: Mutex<HashMap<Digest, Vec<u8>>>,
    uploads: Mutex<HashMap<UploadId, Vec<u8>>>,
    pool: sqlx::PgPool,
}

impl MemoryStore {
    /// How many blobs it holds.
    pub fn held(&self) -> usize {
        self.blobs.lock().expect("an unpoisoned lock").len()
    }

    pub fn recording_into(pool: sqlx::PgPool) -> Self {
        Self {
            blobs: Mutex::default(),
            uploads: Mutex::default(),
            pool,
        }
    }

    async fn record(&self, digest: &Digest, size: usize) -> Result<(), BlobStoreError> {
        sqlx::query(
            "INSERT INTO blob (digest, size) VALUES ($1, $2)
             ON CONFLICT (digest) DO UPDATE SET size = COALESCE(blob.size, EXCLUDED.size)",
        )
        .bind(digest.to_string())
        .bind(size as i64)
        .execute(&self.pool)
        .await
        .map_err(|error| BlobStoreError::Unavailable(Box::new(error)))?;
        Ok(())
    }
}

async fn read_all(mut content: impl AsyncRead + Unpin) -> Result<Vec<u8>, BlobStoreError> {
    let mut bytes = Vec::new();
    content
        .read_to_end(&mut bytes)
        .await
        .map_err(BlobStoreError::UnreadableContent)?;
    Ok(bytes)
}

fn digest_of(bytes: &[u8]) -> Digest {
    super::blob_digest(bytes).parse().expect("a valid digest")
}

impl BlobStore for MemoryStore {
    async fn put(
        &self,
        digest: &Digest,
        content: impl AsyncRead + Unpin + Send,
    ) -> Result<Stored, BlobStoreError> {
        let bytes = read_all(content).await?;
        let actual = digest_of(&bytes);
        if &actual != digest {
            return Err(DigestMismatch {
                expected: digest.clone(),
                actual,
            }
            .into());
        }
        let size = bytes.len();
        let stored = match self.blobs.lock().unwrap().insert(digest.clone(), bytes) {
            Some(_) => Stored::AlreadyPresent,
            None => Stored::Written,
        };
        self.record(digest, size).await?;
        Ok(stored)
    }

    async fn get(&self, digest: &Digest) -> Result<Option<Blob>, BlobStoreError> {
        let blobs = self.blobs.lock().unwrap();
        Ok(blobs.get(digest).map(|bytes| Blob {
            size: bytes.len() as u64,
            content: Box::pin(std::io::Cursor::new(bytes.clone())),
        }))
    }

    async fn exists(&self, digest: &Digest) -> Result<bool, BlobStoreError> {
        Ok(self.blobs.lock().unwrap().contains_key(digest))
    }

    async fn delete(&self, digest: &Digest) -> Result<(), BlobStoreError> {
        self.blobs.lock().unwrap().remove(digest);
        Ok(())
    }
}

impl BlobUploads for MemoryStore {
    async fn start(&self) -> Result<UploadId, UploadError> {
        let upload = UploadId::new();
        self.uploads.lock().unwrap().insert(upload, Vec::new());
        Ok(upload)
    }

    async fn append(
        &self,
        upload: UploadId,
        offset: u64,
        content: impl AsyncRead + Unpin + Send,
    ) -> Result<u64, UploadError> {
        let piece = read_all(content).await?;
        let mut uploads = self.uploads.lock().unwrap();
        let received = uploads.get_mut(&upload).ok_or(UploadError::UnknownUpload)?;
        if offset != received.len() as u64 {
            return Err(UploadError::OutOfOrder {
                expected: received.len() as u64,
            });
        }
        received.extend(piece);
        Ok(received.len() as u64)
    }

    async fn received(&self, upload: UploadId) -> Result<u64, UploadError> {
        let uploads = self.uploads.lock().unwrap();
        let received = uploads.get(&upload).ok_or(UploadError::UnknownUpload)?;
        Ok(received.len() as u64)
    }

    async fn finish(&self, upload: UploadId, digest: &Digest) -> Result<Stored, UploadError> {
        let bytes = self
            .uploads
            .lock()
            .unwrap()
            .remove(&upload)
            .ok_or(UploadError::UnknownUpload)?;
        Ok(self.put(digest, bytes.as_slice()).await?)
    }

    async fn cancel(&self, upload: UploadId) -> Result<(), UploadError> {
        self.uploads
            .lock()
            .unwrap()
            .remove(&upload)
            .map(|_| ())
            .ok_or(UploadError::UnknownUpload)
    }
}
