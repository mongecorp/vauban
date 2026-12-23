//! Pushed manifests read back from the durable store, for the sigstore bundle they carry.

use std::sync::Arc;

use serde::Deserialize;
use tokio::io::AsyncReadExt;
use vauban_storage::contract::{BlobStore, Digest};

use vauban_registry::contract::ManifestTags;

use super::cosign_tag_signatures::{
    MOST_SIGNATURES_UNDER_A_TAG, signed_layer, signed_layers, signed_under,
};
use crate::application::port::{
    AttachedBundle, AttachedLayers, AttestationError, Attestations, KeptDocuments, TagSignature,
};
use crate::domain::{MOST_ATTACHED_LAYERS, ProvenanceClaim};

const IMAGE_MANIFESTS: [&str; 2] = [
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
];

pub struct StoredAttestations<S, T> {
    store: Arc<S>,
    tags: T,
}

impl<S, T> StoredAttestations<S, T> {
    /// The most bytes read from a bundle; a sigstore bundle is a few kilobytes.
    pub const BUNDLE_SIZE_BOUND: usize = 4 * 1024 * 1024;

    pub fn new(store: Arc<S>, tags: T) -> Self {
        Self { store, tags }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Referrer {
    artifact_type: Option<String>,
    #[serde(default)]
    layers: Vec<Descriptor>,
    subject: Option<Descriptor>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Descriptor {
    media_type: String,
    digest: String,
}

/// The layer and artifact types a manifest of signatures or attestations presents itself by.
const ATTACHED_TYPES: [&str; 4] = [
    "application/vnd.dev.cosign.simplesigning.v1+json",
    "application/vnd.dev.sigstore.bundle",
    "application/vnd.dsse.envelope.v1+json",
    "application/vnd.in-toto+json",
];

fn is_attached_type(media_type: &str) -> bool {
    ATTACHED_TYPES
        .iter()
        .any(|attached| media_type.starts_with(attached))
}

impl<S: BlobStore, T: ManifestTags> Attestations for StoredAttestations<S, T> {
    async fn attached_layers(
        &self,
        digest: &Digest,
        media_type: &str,
    ) -> Result<Option<AttachedLayers>, AttestationError> {
        if !IMAGE_MANIFESTS.contains(&media_type) {
            return Ok(None);
        }
        let Ok(manifest) = serde_json::from_slice::<Referrer>(&self.read(digest, None).await?)
        else {
            return Ok(None);
        };
        let presents = manifest
            .artifact_type
            .as_deref()
            .is_some_and(is_attached_type)
            || manifest
                .layers
                .iter()
                .any(|layer| is_attached_type(&layer.media_type));
        if !presents {
            return Ok(None);
        }
        let subject = manifest
            .subject
            .and_then(|subject| subject.digest.parse().ok());
        if manifest.layers.len() > MOST_ATTACHED_LAYERS {
            return Ok(Some(AttachedLayers {
                subject,
                layers: vec![None; manifest.layers.len()],
            }));
        }
        let mut layers = Vec::with_capacity(manifest.layers.len());
        for layer in &manifest.layers {
            layers.push(self.whole(&layer.digest).await?);
        }
        Ok(Some(AttachedLayers { subject, layers }))
    }

    async fn attached_bundle(
        &self,
        digest: &Digest,
        media_type: &str,
    ) -> Result<Option<AttachedBundle>, AttestationError> {
        if !IMAGE_MANIFESTS.contains(&media_type) {
            return Ok(None);
        }
        let Ok(referrer) = serde_json::from_slice::<Referrer>(&self.read(digest, None).await?)
        else {
            return Ok(None);
        };
        let Some(subject) = referrer.subject else {
            return Ok(None);
        };
        let is_bundle = |media_type: &str| media_type == ProvenanceClaim::BUNDLE_MEDIA_TYPE;
        let declared = referrer.artifact_type.as_deref().is_some_and(is_bundle);
        let Some(bundle) = referrer
            .layers
            .iter()
            .find(|layer| is_bundle(&layer.media_type) || declared)
        else {
            return Ok(None);
        };
        let bundle: Digest = bundle
            .digest
            .parse()
            .map_err(|error| unreadable(digest, error))?;
        let subject = subject
            .digest
            .parse()
            .map_err(|error| unreadable(digest, error))?;
        let content = self.read(&bundle, Some(Self::BUNDLE_SIZE_BOUND)).await?;
        if content.len() > Self::BUNDLE_SIZE_BOUND {
            return Ok(None);
        }
        Ok(Some(AttachedBundle {
            subject,
            digest: bundle,
            content,
        }))
    }

    async fn signed_under_tags(
        &self,
        repository: &str,
        digest: &Digest,
        media_type: &str,
    ) -> Result<Vec<TagSignature>, AttestationError> {
        if !IMAGE_MANIFESTS.contains(&media_type) {
            return Ok(Vec::new());
        }
        let tags = self
            .tags
            .tags_ever_at(repository, digest)
            .await
            .map_err(|error| AttestationError::StoreUnavailable(Box::new(error)))?;
        let images: Vec<Digest> = tags.iter().filter_map(|tag| signed_under(tag)).collect();
        if images.is_empty() {
            return Ok(Vec::new());
        }
        let manifest = self.read(digest, Some(Self::BUNDLE_SIZE_BOUND)).await?;
        let Some(layers) = signed_layers(&manifest) else {
            return Ok(Vec::new());
        };
        if layers.len() > MOST_SIGNATURES_UNDER_A_TAG {
            tracing::warn!(
                %digest,
                layers = layers.len(),
                "a manifest under a signature tag carries more signatures than are read"
            );
        }
        let mut signed = Vec::new();
        for layer in layers.into_iter().take(MOST_SIGNATURES_UNDER_A_TAG) {
            let payload = self
                .read(&layer.payload, Some(Self::BUNDLE_SIZE_BOUND))
                .await?;
            signed.extend(images.iter().map(|image| TagSignature {
                image: image.clone(),
                manifest: digest.clone(),
                signature: layer.signature.clone(),
                manifest_content: manifest.clone(),
                payload: payload.clone(),
            }));
        }
        Ok(signed)
    }
}

impl<S: BlobStore, T: Send + Sync> KeptDocuments for StoredAttestations<S, T> {
    async fn bundle(&self, digest: &Digest) -> Result<Vec<u8>, AttestationError> {
        self.read(digest, Some(Self::BUNDLE_SIZE_BOUND)).await
    }

    async fn signature_under_tag(
        &self,
        image: &Digest,
        signature: &Digest,
        manifest: &Digest,
    ) -> Result<Option<TagSignature>, AttestationError> {
        let manifest_content = self.read(manifest, Some(Self::BUNDLE_SIZE_BOUND)).await?;
        let Some(layer) = signed_layer(&manifest_content, signature) else {
            return Ok(None);
        };
        let payload = self
            .read(&layer.payload, Some(Self::BUNDLE_SIZE_BOUND))
            .await?;
        Ok(Some(TagSignature {
            image: image.clone(),
            manifest: manifest.clone(),
            signature: layer.signature,
            manifest_content,
            payload,
        }))
    }
}

impl<S: BlobStore, T> StoredAttestations<S, T> {
    /// A layer's bytes, `None` when it is past the bound, missing or names no digest.
    async fn whole(&self, layer: &str) -> Result<Option<Vec<u8>>, AttestationError> {
        let Ok(layer) = layer.parse() else {
            return Ok(None);
        };
        match self.read(&layer, Some(Self::BUNDLE_SIZE_BOUND)).await {
            Ok(bytes) if bytes.len() <= Self::BUNDLE_SIZE_BOUND => Ok(Some(bytes)),
            Ok(_) | Err(AttestationError::Missing(_)) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// The blob's bytes; given a bound, no more than one byte past it.
    async fn read(
        &self,
        digest: &Digest,
        bound: Option<usize>,
    ) -> Result<Vec<u8>, AttestationError> {
        let blob = self
            .store
            .get(digest)
            .await
            .map_err(|error| AttestationError::StoreUnavailable(Box::new(error)))?
            .ok_or_else(|| AttestationError::Missing(digest.clone()))?;
        let mut bytes = Vec::new();
        let past_the_bound = bound.map_or(u64::MAX, |bound| bound as u64 + 1);
        blob.content
            .take(past_the_bound)
            .read_to_end(&mut bytes)
            .await
            .map_err(|error| AttestationError::StoreUnavailable(Box::new(error)))?;
        Ok(bytes)
    }
}

fn unreadable(digest: &Digest, error: impl ToString) -> AttestationError {
    AttestationError::Unreadable {
        digest: digest.clone(),
        detail: error.to_string(),
    }
}
