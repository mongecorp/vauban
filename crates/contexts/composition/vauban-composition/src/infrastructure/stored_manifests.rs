//! Pushed manifests read back from the durable store, for the layers of the image they describe.

use std::sync::Arc;

use serde::Deserialize;
use tokio::io::AsyncReadExt;
use vauban_storage::contract::{BlobStore, Digest};

use crate::application::port::{ImageManifests, ManifestError, SuppliedDocument};
use crate::domain::IMAGE_MANIFESTS;

const SUPPLIED_SBOMS: [&str; 2] = ["application/vnd.cyclonedx+json", "application/spdx+json"];
/// The most of a config read to tell whether it describes a root filesystem; past it, it is taken
/// for an image's.
const LARGEST_CONFIG_READ: u64 = 4 * 1024 * 1024;
/// The most of a supplied SBOM read; past it, the document is not read and claims nothing.
pub const LARGEST_SUPPLIED_SBOM_READ: u64 = 64 * 1024 * 1024;
const IMAGE_CONFIGS: [&str; 2] = [
    "application/vnd.oci.image.config.v1+json",
    "application/vnd.docker.container.image.v1+json",
];

pub struct StoredImageManifests<S> {
    store: Arc<S>,
}

impl<S> Clone for StoredImageManifests<S> {
    fn clone(&self) -> Self {
        Self::new(self.store.clone())
    }
}

impl<S> StoredImageManifests<S> {
    pub fn new(store: Arc<S>) -> Self {
        Self { store }
    }
}

#[derive(Deserialize)]
struct Manifest {
    config: Option<Descriptor>,
    layers: Vec<Descriptor>,
}

#[derive(Deserialize)]
struct Referrer {
    #[serde(rename = "artifactType")]
    artifact_type: Option<String>,
    layers: Vec<Descriptor>,
    subject: Option<Subject>,
}

#[derive(Deserialize)]
struct Subject {
    digest: String,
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
        if !self.is_an_image(digest, manifest.config.as_ref()).await? {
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

    async fn supplied_sbom(
        &self,
        digest: &Digest,
        media_type: &str,
    ) -> Result<Option<SuppliedDocument>, ManifestError> {
        if !IMAGE_MANIFESTS.contains(&media_type) {
            return Ok(None);
        }
        let Ok(referrer) = serde_json::from_slice::<Referrer>(&self.read(digest).await?) else {
            return Ok(None);
        };
        let Some(subject) = referrer.subject else {
            return Ok(None);
        };
        let is_sbom = |media_type: &str| SUPPLIED_SBOMS.contains(&media_type);
        let declared_sbom = referrer.artifact_type.as_deref().is_some_and(is_sbom);
        let Some(document) = referrer
            .layers
            .iter()
            .find(|layer| is_sbom(&layer.media_type) || declared_sbom)
        else {
            return Ok(None);
        };
        let document: Digest = document
            .digest
            .parse()
            .map_err(|error| unreadable(digest, error))?;
        Ok(Some(SuppliedDocument {
            subject: subject
                .digest
                .parse()
                .map_err(|error| unreadable(digest, error))?,
            content: self.supplied_content(&document).await?,
        }))
    }

    async fn supplied_document(&self, digest: &Digest) -> Result<Vec<u8>, ManifestError> {
        self.supplied_content(digest).await
    }
}

impl<S: BlobStore> StoredImageManifests<S> {
    /// Whether `config` is an image's: declared so, or whatever it declares, unless it is read
    /// whole and names no root filesystem. A manifest that names none is taken for an image's.
    async fn is_an_image(
        &self,
        manifest: &Digest,
        config: Option<&Descriptor>,
    ) -> Result<bool, ManifestError> {
        let Some(config) = config else {
            return Ok(true);
        };
        if IMAGE_CONFIGS.contains(&config.media_type.as_str()) {
            return Ok(true);
        }
        let digest: Digest = config
            .digest
            .parse()
            .map_err(|error| unreadable(manifest, error))?;
        let Some(bytes) = self.read_at_most(&digest, LARGEST_CONFIG_READ).await? else {
            return Ok(true);
        };
        Ok(!names_no_root_filesystem(&bytes))
    }

    /// The blob's bytes, `None` past `most`.
    async fn read_at_most(
        &self,
        digest: &Digest,
        most: u64,
    ) -> Result<Option<Vec<u8>>, ManifestError> {
        let blob = self
            .store
            .get(digest)
            .await
            .map_err(|error| ManifestError::StoreUnavailable(Box::new(error)))?
            .ok_or_else(|| ManifestError::Missing(digest.clone()))?;
        let mut bytes = Vec::new();
        blob.content
            .take(most + 1)
            .read_to_end(&mut bytes)
            .await
            .map_err(|error| ManifestError::StoreUnavailable(Box::new(error)))?;
        Ok((bytes.len() as u64 <= most).then_some(bytes))
    }

    /// The supplied document's bytes, none past the largest read, which an operator is told of.
    async fn supplied_content(&self, document: &Digest) -> Result<Vec<u8>, ManifestError> {
        let content = self
            .read_at_most(document, LARGEST_SUPPLIED_SBOM_READ)
            .await?;
        if content.is_none() {
            tracing::warn!(
                sbom = %document,
                largest_read = LARGEST_SUPPLIED_SBOM_READ,
                "supplied SBOM not read: it is larger than the largest read, so it claims nothing"
            );
        }
        Ok(content.unwrap_or_default())
    }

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

/// Whether `config` is read whole as an object none of whose keys a runtime would take for
/// `rootfs`, matching keys as leniently as it does.
fn names_no_root_filesystem(config: &[u8]) -> bool {
    let Ok(serde_json::Value::Object(config)) = serde_json::from_slice(config) else {
        return false;
    };
    !config.keys().any(|key| folds_to("rootfs", key))
}

/// Whether `key` equals `name` with letters folded as a runtime's JSON decoder folds them.
fn folds_to(name: &str, key: &str) -> bool {
    key.chars()
        .map(|letter| if letter == '\u{17f}' { 's' } else { letter })
        .flat_map(char::to_lowercase)
        .eq(name.chars())
}

fn unreadable(digest: &Digest, error: impl ToString) -> ManifestError {
    ManifestError::Unreadable {
        digest: digest.clone(),
        detail: error.to_string(),
    }
}
