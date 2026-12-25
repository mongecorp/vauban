use std::sync::Arc;

use serde_json::json;
use sha2::{Digest as _, Sha256};
use vauban_identity_contract::PrincipalId;
use vauban_storage::contract::{BlobStore, BlobStoreError, Digest};

use super::port::{Manifests, ManifestsError};
use crate::contract::{AttachError, AttachReferrer, ReferrerDocument};
use crate::domain::{PushedManifest, Referrer, RepositoryName};

const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const OCI_EMPTY: &str = "application/vnd.oci.empty.v1+json";
const EMPTY_CONFIG: &[u8] = b"{}";
const TITLE: &str = "org.opencontainers.image.title";

/// Attaches documents to artefacts as their referrers, through the same record a push makes.
pub struct ReferrerAttachment<M, S> {
    manifests: M,
    store: Arc<S>,
}

impl<M: Manifests, S: BlobStore> ReferrerAttachment<M, S> {
    pub fn new(manifests: M, store: Arc<S>) -> Self {
        Self { manifests, store }
    }

    async fn subject_descriptor(
        &self,
        repository: &RepositoryName,
        subject: &Digest,
    ) -> Result<serde_json::Value, AttachError> {
        let media_type = self
            .manifests
            .media_type(repository, subject)
            .await
            .map_err(refused)?;
        let Some(media_type) = media_type else {
            return Err(AttachError::SubjectNotHeld(subject.clone()));
        };
        let Some(held) = self.store.get(subject).await.map_err(unavailable)? else {
            return Err(AttachError::SubjectIncomplete(subject.clone()));
        };
        Ok(json!({ "mediaType": media_type, "digest": subject.to_string(), "size": held.size }))
    }

    /// Which of `candidates`, digests of manifests this attachment would have written, already
    /// refers to `subject` as `artifact_type`.
    async fn already_attached(
        &self,
        repository: &RepositoryName,
        subject: &Digest,
        artifact_type: &str,
        candidates: &[Digest],
    ) -> Result<Option<Digest>, AttachError> {
        let referrers = self
            .manifests
            .referrers(repository, subject, Some(artifact_type))
            .await
            .map_err(refused)?;
        Ok(candidates
            .iter()
            .find(|candidate| {
                referrers
                    .iter()
                    .any(|referrer| &referrer.digest == *candidate)
            })
            .cloned())
    }

    async fn stored(&self, content: &[u8]) -> Result<Digest, AttachError> {
        let digest = digest_of(content);
        self.store
            .put(&digest, content)
            .await
            .map_err(unavailable)?;
        Ok(digest)
    }
}

impl<M: Manifests, S: BlobStore> AttachReferrer for ReferrerAttachment<M, S> {
    async fn attach(&self, document: &ReferrerDocument) -> Result<Digest, AttachError> {
        let repository: RepositoryName = document
            .repository
            .parse()
            .map_err(|_| AttachError::NotARepository(document.repository.clone()))?;
        let subject = self
            .subject_descriptor(&repository, &document.subject)
            .await?;
        let config = self.stored(EMPTY_CONFIG).await?;
        let layer = self.stored(&document.content).await?;
        let layer_descriptor = json!({
            "mediaType": document.media_type,
            "digest": layer.to_string(),
            "size": document.content.len(),
        });
        let mut named_layer = layer_descriptor.clone();
        named_layer["annotations"] = json!({ TITLE: document.file_name });
        let manifest = referrer_manifest(document, &config, named_layer, &subject);
        let unnamed = referrer_manifest(document, &config, layer_descriptor, &subject);
        let candidates = [digest_of(&manifest), digest_of(&unnamed)];
        let held = self
            .already_attached(
                &repository,
                &document.subject,
                &document.artifact_type,
                &candidates,
            )
            .await?;
        if let Some(held) = held {
            return Ok(held);
        }
        let digest = self.stored(&manifest).await?;
        let referrer = Referrer {
            digest: digest.clone(),
            media_type: OCI_MANIFEST.to_owned(),
            size: manifest.len() as u64,
            artifact_type: Some(document.artifact_type.clone()),
            annotations: Default::default(),
        };
        let pushed = PushedManifest {
            repository,
            digest: digest.clone(),
            media_type: OCI_MANIFEST.to_owned(),
            tag: None,
            subject: Some((document.subject.clone(), referrer)),
            references: vec![config, layer],
            lists: Vec::new(),
            has_attachments_to_ask: false,
            is_pulled_through: false,
            pushed_by: PrincipalId::SYSTEM,
        };
        self.manifests.record(&pushed).await.map_err(refused)?;
        Ok(digest)
    }
}

/// The manifest that refers to `subject` with `layer` over the empty config, as attaching writes
/// it: the same bytes for the same document, so attaching it again finds it by digest.
fn referrer_manifest(
    document: &ReferrerDocument,
    config: &Digest,
    layer: serde_json::Value,
    subject: &serde_json::Value,
) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "artifactType": document.artifact_type,
        "config": { "mediaType": OCI_EMPTY, "digest": config.to_string(), "size": EMPTY_CONFIG.len() },
        "layers": [layer],
        "subject": subject,
    }))
    .expect("a JSON value always serialises")
}

fn digest_of(content: &[u8]) -> Digest {
    let encoded: String = Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{encoded}")
        .parse()
        .expect("a SHA-256 in hex is a digest")
}

fn refused(error: ManifestsError) -> AttachError {
    match error {
        ManifestsError::QuotaExceeded => AttachError::QuotaExceeded,
        other => AttachError::Unavailable(Box::new(other)),
    }
}

fn unavailable(error: BlobStoreError) -> AttachError {
    AttachError::Unavailable(Box::new(error))
}
