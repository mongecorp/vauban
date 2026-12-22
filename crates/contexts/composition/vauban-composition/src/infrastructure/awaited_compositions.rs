//! Whether an artefact not composed yet will be, told from what it is held as and its stored
//! manifest.

use vauban_registry::contract::{HeldMediaTypes, NPM_TARBALL};
use vauban_storage::contract::Digest;

use crate::application::port::ImageManifests;
use crate::contract::{AwaitedCompositions, ReadModelError};

pub struct StoredAwaitedCompositions<H, M> {
    held: H,
    manifests: M,
}

impl<H, M> StoredAwaitedCompositions<H, M> {
    pub fn new(held: H, manifests: M) -> Self {
        Self { held, manifests }
    }
}

impl<H: HeldMediaTypes, M: ImageManifests> AwaitedCompositions for StoredAwaitedCompositions<H, M> {
    async fn is_awaited(&self, digest: &Digest) -> Result<bool, ReadModelError> {
        for media_type in self.held.media_types_of(digest).await.map_err(unread)? {
            if media_type == NPM_TARBALL || self.is_image(digest, &media_type).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl<H, M: ImageManifests> StoredAwaitedCompositions<H, M> {
    async fn is_image(&self, digest: &Digest, media_type: &str) -> Result<bool, ReadModelError> {
        let supplied = self.manifests.supplied_sbom(digest, media_type).await;
        if supplied.map_err(unread)?.is_some() {
            return Ok(false);
        }
        let layers = self.manifests.layers(digest, media_type).await;
        Ok(layers.map_err(unread)?.is_some())
    }
}

fn unread(error: impl std::error::Error + Send + Sync + 'static) -> ReadModelError {
    ReadModelError(Box::new(error))
}
