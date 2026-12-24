//! Pushed manifests read back from the durable store, for the layers of the image they describe.

use std::sync::Arc;

use serde::Deserialize;
use tokio::io::AsyncReadExt;
use vauban_registry::contract::{Descriptor as ConfigDescriptor, ImageManifest};
use vauban_storage::contract::{BlobStore, Digest};

use crate::application::port::{ImageManifests, ManifestError, SbomReferrers, SuppliedDocument};
use crate::domain::IMAGE_MANIFESTS;

const CYCLONEDX: &str = "application/vnd.cyclonedx+json";
const SPDX: &str = "application/spdx+json";
const SUPPLIED_SBOMS: [&str; 2] = [CYCLONEDX, SPDX];
/// The most of a config read to tell whether it describes a root filesystem; past it, it is taken
/// for an image's.
const LARGEST_CONFIG_READ: u64 = 4 * 1024 * 1024;
/// The most of a supplied SBOM read; past it, the document is not read and claims nothing.
pub const LARGEST_SUPPLIED_SBOM_READ: u64 = 64 * 1024 * 1024;
/// The most layers an SBOM pushed as a referrer holds; past them, it is not one.
const MOST_SBOM_LAYERS: usize = 64;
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
        let manifest = ImageManifest::read(&self.read(digest).await?)
            .map_err(|error| unreadable(digest, error))?;
        if !self.is_an_image(&manifest.config).await? {
            return Ok(None);
        }
        Ok(Some(
            manifest
                .layers
                .into_iter()
                .map(|layer| layer.digest)
                .collect(),
        ))
    }

    async fn supplied_sbom(
        &self,
        digest: &Digest,
        media_type: &str,
    ) -> Result<Option<SuppliedDocument>, ManifestError> {
        if !IMAGE_MANIFESTS.contains(&media_type) {
            return Ok(None);
        }
        let Some((subject, document)) = self.sbom_referrer(digest).await? else {
            return Ok(None);
        };
        Ok(Some(SuppliedDocument {
            subject,
            content: self.supplied_content(&document).await?,
        }))
    }

    async fn is_supplied_sbom(
        &self,
        digest: &Digest,
        media_type: &str,
    ) -> Result<bool, ManifestError> {
        if !IMAGE_MANIFESTS.contains(&media_type) {
            return Ok(false);
        }
        Ok(self.supplied_sbom_subject(digest).await?.is_some())
    }

    async fn supplied_document(&self, digest: &Digest) -> Result<Vec<u8>, ManifestError> {
        self.supplied_content(digest).await
    }
}

impl<S: BlobStore> StoredImageManifests<S> {
    /// The image an SBOM pushed as a referrer is about, and the layer holding the document; `None`
    /// for any other manifest.
    async fn sbom_referrer(
        &self,
        digest: &Digest,
    ) -> Result<Option<(Digest, Digest)>, ManifestError> {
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
        let parsed = |digest_text: &str| {
            digest_text
                .parse()
                .map_err(|error| unreadable(digest, error))
        };
        Ok(Some((parsed(&subject.digest)?, parsed(&document.digest)?)))
    }

    /// The image an SBOM pushed as a referrer is about, when the manifest describes nothing an
    /// image is and every layer is read whole as the SBOM its media type declares.
    async fn supplied_sbom_subject(
        &self,
        digest: &Digest,
    ) -> Result<Option<Digest>, ManifestError> {
        let bytes = self.read(digest).await?;
        let (Ok(referrer), Ok(manifest)) = (
            serde_json::from_slice::<Referrer>(&bytes),
            ImageManifest::read(&bytes),
        ) else {
            return Ok(None);
        };
        let Some(subject) = referrer.subject else {
            return Ok(None);
        };
        let layers = manifest.layers.len();
        if !(1..=MOST_SBOM_LAYERS).contains(&layers) || self.is_an_image(&manifest.config).await? {
            return Ok(None);
        }
        let mut unread = LARGEST_SUPPLIED_SBOM_READ;
        for layer in &manifest.layers {
            let Some(read) = self.sbom_read_within(layer, unread).await? else {
                return Ok(None);
            };
            unread -= read;
        }
        subject
            .digest
            .parse()
            .map(Some)
            .map_err(|error| unreadable(digest, error))
    }

    /// How many bytes `layer` holds, when it is read whole within `most` as the SBOM its media
    /// type declares; `None` otherwise.
    async fn sbom_read_within(
        &self,
        layer: &ConfigDescriptor,
        most: u64,
    ) -> Result<Option<u64>, ManifestError> {
        let Some(key) = sbom_key(&layer.media_type) else {
            return Ok(None);
        };
        let Some(bytes) = self.read_at_most(&layer.digest, most).await? else {
            return Ok(None);
        };
        let Ok(serde_json::Value::Object(document)) = serde_json::from_slice(&bytes) else {
            return Ok(None);
        };
        let is_sbom = match key {
            SbomKey::BomFormat => {
                document.get("bomFormat").and_then(|format| format.as_str()) == Some("CycloneDX")
            }
            SbomKey::SpdxVersion => document
                .get("spdxVersion")
                .is_some_and(|version| version.is_string()),
        };
        Ok(is_sbom.then_some(bytes.len() as u64))
    }

    /// Whether `config` is an image's: declared so, or whatever it declares, unless it is read
    /// whole and names no root filesystem.
    async fn is_an_image(&self, config: &ConfigDescriptor) -> Result<bool, ManifestError> {
        if IMAGE_CONFIGS.contains(&config.media_type.as_str()) {
            return Ok(true);
        }
        let Some(bytes) = self
            .read_at_most(&config.digest, LARGEST_CONFIG_READ)
            .await?
        else {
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

enum SbomKey {
    BomFormat,
    SpdxVersion,
}

/// The key a supplied SBOM of `media_type` is told by.
fn sbom_key(media_type: &str) -> Option<SbomKey> {
    match media_type {
        CYCLONEDX => Some(SbomKey::BomFormat),
        SPDX => Some(SbomKey::SpdxVersion),
        _ => None,
    }
}

fn unreadable(digest: &Digest, error: impl ToString) -> ManifestError {
    ManifestError::Unreadable {
        digest: digest.clone(),
        detail: error.to_string(),
    }
}

impl<S: BlobStore> SbomReferrers for StoredImageManifests<S> {
    async fn sbom_subject(&self, manifest: &Digest) -> Result<Option<Digest>, ManifestError> {
        self.supplied_sbom_subject(manifest).await
    }
}
