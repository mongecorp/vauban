use std::sync::Arc;

use tokio::io::AsyncReadExt;
use vauban_storage::contract::{BlobStore, Digest};

use crate::application::port::{ManifestDocumentError, ManifestDocuments};

/// Manifests as the durable store holds them.
pub struct StoredManifestDocuments<S>(pub Arc<S>);

impl<S: BlobStore> ManifestDocuments for StoredManifestDocuments<S> {
    async fn read(&self, digest: &Digest) -> Result<Vec<u8>, ManifestDocumentError> {
        let blob = self
            .0
            .get(digest)
            .await
            .map_err(|error| ManifestDocumentError(Box::new(error)))?
            .ok_or_else(|| ManifestDocumentError(format!("{digest} is not stored").into()))?;
        let mut bytes = Vec::new();
        let mut content = blob.content;
        content
            .read_to_end(&mut bytes)
            .await
            .map_err(|error| ManifestDocumentError(Box::new(error)))?;
        Ok(bytes)
    }
}
