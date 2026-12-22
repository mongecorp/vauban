use std::sync::Arc;

use tokio::io::AsyncReadExt;
use tokio_util::io::SyncIoBridge;
use vauban_storage::contract::{BlobContent, BlobStore, Digest};

use super::bounded_json;
use crate::application::port::{DeclaredType, JsonDocumentError, JsonDocuments};

/// Documents as the durable store holds them.
pub struct StoredJsonDocuments<S>(pub Arc<S>);

impl<S: BlobStore> JsonDocuments for StoredJsonDocuments<S> {
    async fn read(
        &self,
        digest: &Digest,
        at_most: usize,
    ) -> Result<Option<Vec<u8>>, JsonDocumentError> {
        let content = self.content(digest).await?;
        let mut bytes = Vec::new();
        content
            .take(at_most as u64 + 1)
            .read_to_end(&mut bytes)
            .await
            .map_err(unreadable)?;
        Ok((bytes.len() <= at_most).then_some(bytes))
    }

    async fn declared_type(
        &self,
        digest: &Digest,
        at_most: u64,
    ) -> Result<DeclaredType, JsonDocumentError> {
        let content = SyncIoBridge::new(self.content(digest).await?);
        tokio::task::spawn_blocking(move || bounded_json::declared_type(content, at_most))
            .await
            .map_err(unreadable)?
            .map_err(unreadable)
    }
}

impl<S: BlobStore> StoredJsonDocuments<S> {
    async fn content(&self, digest: &Digest) -> Result<BlobContent, JsonDocumentError> {
        let blob = self.0.get(digest).await.map_err(unreadable)?;
        blob.map(|blob| blob.content)
            .ok_or_else(|| JsonDocumentError(format!("{digest} is not stored").into()))
    }
}

fn unreadable(error: impl std::error::Error + Send + Sync + 'static) -> JsonDocumentError {
    JsonDocumentError(Box::new(error))
}
