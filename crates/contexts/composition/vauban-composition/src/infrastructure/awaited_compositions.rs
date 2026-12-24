//! Why an artefact is not composed, told from what it is held as, its stored manifest, and what
//! became of composing it.

use vauban_registry::contract::{HeldMediaTypes, MAVEN_JAR, NPM_TARBALL, OCI_INDEX_TYPES};
use vauban_storage::contract::Digest;

use crate::application::port::{GivenUpCompositions, ImageManifests, ManifestError};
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
        let held = self.held.media_types_of(digest).await.map_err(unread)?;
        if held
            .iter()
            .any(|held| OCI_INDEX_TYPES.contains(&held.as_str()))
        {
            return Ok(Uncomposed::Listing);
        }
        if !self.is_composable(digest, &held).await? {
            return Ok(Uncomposed::Never);
        }
        if self.given_up.is_given_up(digest).await? {
            return Ok(Uncomposed::GivenUp);
        }
        Ok(Uncomposed::Awaited)
    }
}

impl<H: HeldMediaTypes, M: ImageManifests, G> StoredAwaitedCompositions<H, M, G> {
    async fn is_composable(
        &self,
        digest: &Digest,
        held: &[String],
    ) -> Result<bool, ReadModelError> {
        for media_type in held {
            let is_composed_whole = media_type == NPM_TARBALL || media_type == MAVEN_JAR;
            if is_composed_whole || self.is_image(digest, media_type).await? {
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
        match self.manifests.layers(digest, media_type).await {
            Ok(layers) => Ok(layers.is_some()),
            Err(ManifestError::Unreadable { .. }) => Ok(true),
            Err(error) => Err(unread(error)),
        }
    }
}

fn unread(error: impl std::error::Error + Send + Sync + 'static) -> ReadModelError {
    ReadModelError(Box::new(error))
}
