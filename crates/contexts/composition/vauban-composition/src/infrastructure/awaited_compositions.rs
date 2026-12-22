//! Why an artefact is not composed, told from what it is held as, its stored manifest, and what
//! became of composing it.

use vauban_registry::contract::{HeldMediaTypes, NPM_TARBALL};
use vauban_storage::contract::Digest;

use crate::application::port::{GivenUpCompositions, ImageManifests};
use crate::contract::{AwaitedCompositions, ReadModelError, Uncomposed};

pub struct StoredAwaitedCompositions<H, M, G> {
    held: H,
    manifests: M,
    given_up: G,
}

impl<H, M, G> StoredAwaitedCompositions<H, M, G> {
    pub fn new(held: H, manifests: M, given_up: G) -> Self {
        Self {
            held,
            manifests,
            given_up,
        }
    }
}

impl<H, M, G> AwaitedCompositions for StoredAwaitedCompositions<H, M, G>
where
    H: HeldMediaTypes,
    M: ImageManifests,
    G: GivenUpCompositions,
{
    async fn why_uncomposed(&self, digest: &Digest) -> Result<Uncomposed, ReadModelError> {
        if !self.is_composable(digest).await? {
            return Ok(Uncomposed::Never);
        }
        if self.given_up.is_given_up(digest).await? {
            return Ok(Uncomposed::GivenUp);
        }
        Ok(Uncomposed::Awaited)
    }
}

impl<H: HeldMediaTypes, M: ImageManifests, G> StoredAwaitedCompositions<H, M, G> {
    async fn is_composable(&self, digest: &Digest) -> Result<bool, ReadModelError> {
        for media_type in self.held.media_types_of(digest).await.map_err(unread)? {
            if media_type == NPM_TARBALL || self.is_image(digest, &media_type).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }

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
