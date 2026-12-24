//! Why an artefact is not composed, told from what it is held as, its stored manifest, and what
//! became of composing it.

use vauban_registry::contract::{HeldMediaTypes, MAVEN_JAR, NPM_TARBALL, OCI_INDEX_TYPES};
use vauban_storage::contract::Digest;

use crate::application::port::{
    GivenUpCompositions, ImageManifests, LearntComposability, ManifestError,
};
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
    G: GivenUpCompositions + LearntComposability,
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

impl<H: HeldMediaTypes, M: ImageManifests, G: LearntComposability>
    StoredAwaitedCompositions<H, M, G>
{
    async fn is_composable(
        &self,
        digest: &Digest,
        held: &[String],
    ) -> Result<bool, ReadModelError> {
        for media_type in held {
            if self.is_composable_as(digest, media_type).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether anything composes `digest` held as `media_type`, as learnt, or else as stored,
    /// then learnt.
    async fn is_composable_as(
        &self,
        digest: &Digest,
        media_type: &str,
    ) -> Result<bool, ReadModelError> {
        if let Some(is_composable) = self.given_up.is_composable(digest, media_type).await? {
            return Ok(is_composable);
        }
        let is_composed_whole = media_type == NPM_TARBALL || media_type == MAVEN_JAR;
        let is_composable = is_composed_whole || self.is_image(digest, media_type).await?;
        self.given_up
            .learn(digest, media_type, is_composable)
            .await
            .map_err(unread)?;
        Ok(is_composable)
    }

    async fn is_image(&self, digest: &Digest, media_type: &str) -> Result<bool, ReadModelError> {
        let is_supplied = self.manifests.is_supplied_sbom(digest, media_type).await;
        if is_supplied.map_err(unread)? {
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
