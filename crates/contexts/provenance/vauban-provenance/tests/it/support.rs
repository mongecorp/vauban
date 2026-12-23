//! Manifests and documents held in memory, through the storage context's published contract.

use std::collections::HashMap;
use std::sync::Mutex;

use tokio::io::{AsyncRead, AsyncReadExt};
use vauban_registry::contract::{HeldMediaTypes, ManifestTags, PlacementsError};
use vauban_storage::contract::{Blob, BlobStore, BlobStoreError, Digest, Stored};

#[derive(Default)]
pub struct MemoryStore {
    blobs: Mutex<HashMap<Digest, Vec<u8>>>,
}

impl MemoryStore {
    /// Holds `bytes` under a digest no other test uses, as a push would.
    pub fn hold(&self, bytes: Vec<u8>) -> Digest {
        let digest: Digest = format!(
            "sha256:{}{}",
            uuid::Uuid::now_v7().simple(),
            uuid::Uuid::now_v7().simple()
        )
        .parse()
        .expect("a valid digest");
        self.blobs
            .lock()
            .expect("an unpoisoned store")
            .insert(digest.clone(), bytes);
        digest
    }
}

impl BlobStore for MemoryStore {
    async fn put(
        &self,
        digest: &Digest,
        mut content: impl AsyncRead + Unpin + Send,
    ) -> Result<Stored, BlobStoreError> {
        let mut bytes = Vec::new();
        content
            .read_to_end(&mut bytes)
            .await
            .map_err(BlobStoreError::UnreadableContent)?;
        self.blobs
            .lock()
            .expect("an unpoisoned store")
            .insert(digest.clone(), bytes);
        Ok(Stored::Written)
    }

    async fn get(&self, digest: &Digest) -> Result<Option<Blob>, BlobStoreError> {
        let bytes = self
            .blobs
            .lock()
            .expect("an unpoisoned store")
            .get(digest)
            .cloned();
        Ok(bytes.map(|bytes| Blob {
            size: bytes.len() as u64,
            content: Box::pin(std::io::Cursor::new(bytes)),
        }))
    }

    async fn exists(&self, digest: &Digest) -> Result<bool, BlobStoreError> {
        Ok(self
            .blobs
            .lock()
            .expect("an unpoisoned store")
            .contains_key(digest))
    }

    async fn delete(&self, digest: &Digest) -> Result<(), BlobStoreError> {
        self.blobs
            .lock()
            .expect("an unpoisoned store")
            .remove(digest);
        Ok(())
    }
}

/// A registry whose manifests were pushed under no tag.
pub struct Untagged;

impl ManifestTags for Untagged {
    async fn tags_ever_at(&self, _: &str, _: &Digest) -> Result<Vec<String>, PlacementsError> {
        Ok(Vec::new())
    }
}

/// Holds every artefact in some repository, as an image or as an npm package, or none in any.
pub enum Held {
    Somewhere,
    AsAnNpmPackage,
    Nowhere,
}

impl HeldMediaTypes for Held {
    async fn media_types_of(&self, _: &Digest) -> Result<Vec<String>, PlacementsError> {
        match self {
            Held::Somewhere => Ok(vec![
                "application/vnd.oci.image.manifest.v1+json".to_owned(),
            ]),
            Held::AsAnNpmPackage => Ok(vec![vauban_registry::contract::NPM_TARBALL.to_owned()]),
            Held::Nowhere => Ok(Vec::new()),
        }
    }
}
