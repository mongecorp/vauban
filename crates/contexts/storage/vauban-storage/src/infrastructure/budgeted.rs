//! A durable store whose transfers each take a share of the process's memory budget, for as long
//! as they last.

use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, ReadBuf};
use vauban_memory_budget::{MIB, MemoryBudget, Share, ShareRefused};

use super::s3::PART_SIZE;
use crate::contract::{
    Blob, BlobContent, BlobStore, BlobStoreError, BlobUploads, Digest, Stored, UploadError,
    UploadId,
};

/// What the connections of a transfer, to the client and to the store, buffer at most.
const BUFFERED: usize = MIB;
/// What writing holds: the part being sent, and the buffers.
const WRITING: usize = PART_SIZE + BUFFERED;
/// What reading a blob holds beside its bytes, however small it is.
const LEAST_BUFFERED: usize = MIB / 8;

pub struct Budgeted<S> {
    store: S,
    budget: MemoryBudget,
}

impl<S> Budgeted<S> {
    pub fn new(store: S, budget: MemoryBudget) -> Self {
        Self { store, budget }
    }

    async fn share(&self, bytes: usize) -> Result<Share, BlobStoreError> {
        self.budget.share(bytes).await.map_err(unavailable)
    }
}

fn unavailable(refused: ShareRefused) -> BlobStoreError {
    BlobStoreError::Unavailable(Box::new(refused))
}

/// A blob being read, and the share its reader holds.
struct Held {
    content: BlobContent,
    _share: Share,
}

impl AsyncRead for Held {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.content.as_mut().poll_read(context, buffer)
    }
}

impl<S: BlobStore> BlobStore for Budgeted<S> {
    async fn put(
        &self,
        digest: &Digest,
        content: impl AsyncRead + Unpin + Send,
    ) -> Result<Stored, BlobStoreError> {
        let _share = self.share(WRITING).await?;
        self.store.put(digest, content).await
    }

    async fn get(&self, digest: &Digest) -> Result<Option<Blob>, BlobStoreError> {
        let mut share = self.share(BUFFERED).await?;
        let Some(Blob { size, content }) = self.store.get(digest).await? else {
            return Ok(None);
        };
        let size_held = usize::try_from(size).unwrap_or(BUFFERED);
        share.shrink_to(size_held.saturating_add(LEAST_BUFFERED).min(BUFFERED));
        Ok(Some(Blob {
            size,
            content: Box::pin(Held {
                content,
                _share: share,
            }),
        }))
    }

    async fn exists(&self, digest: &Digest) -> Result<bool, BlobStoreError> {
        self.store.exists(digest).await
    }

    async fn delete(&self, digest: &Digest) -> Result<(), BlobStoreError> {
        self.store.delete(digest).await
    }
}

impl<S: BlobStore + BlobUploads> BlobUploads for Budgeted<S> {
    async fn start(&self) -> Result<UploadId, UploadError> {
        self.store.start().await
    }

    async fn append(
        &self,
        upload: UploadId,
        offset: u64,
        content: impl AsyncRead + Unpin + Send,
    ) -> Result<u64, UploadError> {
        let _share = self.share(WRITING).await?;
        self.store.append(upload, offset, content).await
    }

    async fn received(&self, upload: UploadId) -> Result<u64, UploadError> {
        self.store.received(upload).await
    }

    async fn finish(&self, upload: UploadId, digest: &Digest) -> Result<Stored, UploadError> {
        let _share = self.share(WRITING).await?;
        self.store.finish(upload, digest).await
    }

    async fn cancel(&self, upload: UploadId) -> Result<(), UploadError> {
        self.store.cancel(upload).await
    }
}
