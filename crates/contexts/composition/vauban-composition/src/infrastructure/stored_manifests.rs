//! Pushed manifests read back from the durable store, for the layers of the image they describe.

use std::sync::Arc;

use serde::Deserialize;
use tokio::io::AsyncReadExt;
use vauban_storage::contract::{BlobStore, Digest};

use crate::application::port::{ImageManifests, ManifestError};

const IMAGE_MANIFESTS: [&str; 2] = [
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
];
const IMAGE_CONFIGS: [&str; 2] = [
    "application/vnd.oci.image.config.v1+json",
    "application/vnd.docker.container.image.v1+json",
];

pub struct StoredImageManifests<S> {
    store: Arc<S>,
}

impl<S> StoredImageManifests<S> {
    pub fn new(store: Arc<S>) -> Self {
        Self { store }
    }
}

#[derive(Deserialize)]
struct Manifest {
    config: Descriptor,
    layers: Vec<Descriptor>,
}

#[derive(Deserialize)]
struct Descriptor {
    #[serde(rename = "mediaType")]
    media_type: String,
    digest: String,
}

impl<S: BlobStore> ImageManifests for StoredImageManifests<S> {
    async fn layers(
        &self,
        digest: &Digest,
        media_type: &str,
    ) -> Result<Option<Vec<Digest>>, ManifestError> {
        if !IMAGE_MANIFESTS.contains(&media_type) {
            return Ok(None);
        }
        let manifest: Manifest = serde_json::from_slice(&self.read(digest).await?)
            .map_err(|error| unreadable(digest, error))?;
        if !IMAGE_CONFIGS.contains(&manifest.config.media_type.as_str()) {
            return Ok(None);
        }
        let layers = manifest
            .layers
            .iter()
            .map(|layer| layer.digest.parse())
            .collect::<Result<_, _>>()
            .map_err(|error| unreadable(digest, error))?;
        Ok(Some(layers))
    }
}

impl<S: BlobStore> StoredImageManifests<S> {
    async fn read(&self, digest: &Digest) -> Result<Vec<u8>, ManifestError> {
        let blob = self
            .store
            .get(digest)
            .await
            .map_err(|error| ManifestError::StoreUnavailable(Box::new(error)))?
            .ok_or_else(|| ManifestError::Missing(digest.clone()))?;
        let mut bytes = Vec::new();
        let mut content = blob.content;
        content
            .read_to_end(&mut bytes)
            .await
            .map_err(|error| ManifestError::StoreUnavailable(Box::new(error)))?;
        Ok(bytes)
    }
}

fn unreadable(digest: &Digest, error: impl ToString) -> ManifestError {
    ManifestError::Unreadable {
        digest: digest.clone(),
        detail: error.to_string(),
    }
}
