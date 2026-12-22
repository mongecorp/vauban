use std::sync::Arc;

use tokio::io::AsyncReadExt;
use vauban_storage::contract::{BlobStore, Digest};

use crate::application::port::{JsonDocumentError, JsonDocuments};

/// Documents as the durable store holds them.
pub struct StoredJsonDocuments<S>(pub Arc<S>);

impl<S: BlobStore> JsonDocuments for StoredJsonDocuments<S> {
    async fn read(
        &self,
        digest: &Digest,
        at_most: usize,
    ) -> Result<Option<Vec<u8>>, JsonDocumentError> {
        let blob = self
            .0
            .get(digest)
            .await
            .map_err(|error| JsonDocumentError(Box::new(error)))?
            .ok_or_else(|| JsonDocumentError(format!("{digest} is not stored").into()))?;
        let mut bytes = Vec::new();
        let mut content = blob.content.take(at_most as u64 + 1);
        content
            .read_to_end(&mut bytes)
            .await
            .map_err(|error| JsonDocumentError(Box::new(error)))?;
        Ok((bytes.len() <= at_most).then_some(bytes))
    }
}
