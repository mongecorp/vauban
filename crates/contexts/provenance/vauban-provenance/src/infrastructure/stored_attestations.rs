//! Pushed manifests read back from the durable store, for the sigstore bundle they carry.

use std::sync::Arc;

use serde::Deserialize;
use tokio::io::AsyncReadExt;
use vauban_storage::contract::{BlobStore, Digest};

use crate::application::port::{AttachedBundle, AttestationError, Attestations};
use crate::domain::ProvenanceClaim;

const IMAGE_MANIFESTS: [&str; 2] = [
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
];

pub struct StoredAttestations<S> {
    store: Arc<S>,
}

impl<S> StoredAttestations<S> {
    pub fn new(store: Arc<S>) -> Self {
        Self { store }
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

impl<S: BlobStore> Attestations for StoredAttestations<S> {
    async fn attached_bundle(
        &self,
        digest: &Digest,
        media_type: &str,
    ) -> Result<Option<AttachedBundle>, AttestationError> {
        if !IMAGE_MANIFESTS.contains(&media_type) {
            return Ok(None);
        }
        let Ok(referrer) = serde_json::from_slice::<Referrer>(&self.read(digest).await?) else {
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
        Ok(Some(AttachedBundle {
            subject: subject
                .digest
                .parse()
                .map_err(|error| unreadable(digest, error))?,
            content: self.read(&bundle).await?,
        }))
    }
}

impl<S: BlobStore> StoredAttestations<S> {
    async fn read(&self, digest: &Digest) -> Result<Vec<u8>, AttestationError> {
        let blob = self
            .store
            .get(digest)
            .await
            .map_err(|error| AttestationError::StoreUnavailable(Box::new(error)))?
            .ok_or_else(|| AttestationError::Missing(digest.clone()))?;
        let mut bytes = Vec::new();
        let mut content = blob.content;
        content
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
