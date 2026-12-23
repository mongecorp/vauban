use std::collections::HashMap;

use serde::Deserialize;
use serde::de::DeserializeOwned;
use time::OffsetDateTime;
use vauban_policy_contract::{PromotionDecision, Refusal};
use vauban_storage::contract::Digest;

use super::port::{DeclaredType, JsonDocuments, Manifests, PromotedImages, PromotedImagesError};
use crate::contract::OCI_INDEX_TYPES;
use crate::domain::{
    DEEPEST_INDEX, KeptManifest, LARGEST_ATTESTATION, LARGEST_MANIFEST, ListedManifest,
    MOST_ATTESTATION_READ, MOST_LISTED_MANIFESTS, Platform, PromotedImage, RepositoryName,
    Unjudgeable, UnjudgeableReason,
};

const IMAGE_CONFIGS: [&str; 2] = [
    "application/vnd.oci.image.config.v1+json",
    "application/vnd.docker.container.image.v1+json",
];
const IN_TOTO: &str = "application/vnd.in-toto+json";
const STATEMENTS: [&str; 2] = [
    "https://in-toto.io/Statement/v0.1",
    "https://in-toto.io/Statement/v1",
];

/// What policy decides of a promotion, and the listed image behind a refusal, if one is.
pub(super) enum Decided {
    Promotable,
    Refused(Refusal, Option<ListedManifest>),
    Unjudgeable(Unjudgeable),
    Unavailable,
}

/// Asks policy about every image `digest` is decided by, each listed one as arriving with
/// `digest`: all must be promotable, and one refused settles it before one not judged yet.
pub(super) async fn decided<Asked>(
    images: &impl PromotedImages,
    source: &RepositoryName,
    digest: &Digest,
    ask: impl Fn(Digest, OffsetDateTime, Option<Digest>) -> Asked,
) -> Result<Decided, PromotedImagesError>
where
    Asked: Future<Output = PromotionDecision>,
{
    let images = match images.images_of(source, digest).await {
        Err(PromotedImagesError::Unjudgeable(why)) => return Ok(Decided::Unjudgeable(*why)),
        images => images?,
    };
    let mut decided = Decided::Promotable;
    for image in images {
        let arriving_with = image.listed.is_some().then(|| digest.clone());
        match ask(image.digest, image.aged_from, arriving_with).await {
            PromotionDecision::Promote => {}
            PromotionDecision::Refuse(refusal) => {
                return Ok(Decided::Refused(refusal, image.listed));
            }
            PromotionDecision::RefuseUnevaluable(why) => {
                if matches!(decided, Decided::Promotable) {
                    decided = Decided::Unjudgeable(Unjudgeable {
                        reason: UnjudgeableReason::Unevaluable(why),
                        listed: image.listed,
                        missing: Vec::new(),
                    });
                }
            }
            PromotionDecision::RefuseUnavailable => return Ok(Decided::Unavailable),
        }
    }
    Ok(decided)
}

/// The images an artefact is decided by, read from the indexes that list them.
pub struct ListedImages<M, D> {
    pub manifests: M,
    pub documents: D,
}

impl<M: Manifests, D: JsonDocuments> PromotedImages for ListedImages<M, D> {
    async fn images_of(
        &self,
        source: &RepositoryName,
        digest: &Digest,
    ) -> Result<Vec<PromotedImage>, PromotedImagesError> {
        let kept = self
            .kept(source, digest)
            .await?
            .ok_or_else(|| unjudgeable(UnjudgeableReason::ListsWhatIsNotHeld, None))?;
        if !is_index(&kept) {
            return Ok(vec![PromotedImage {
                digest: digest.clone(),
                aged_from: kept.aged_from,
                listed: None,
            }]);
        }
        let Listing {
            images,
            attestations,
        } = self.listing(source, digest).await?;
        let is_listed = |image: &str| images.iter().any(|one| one.digest.to_string() == image);
        if let Some((_, astray)) = attestations
            .into_iter()
            .find(|(attested, _)| !attested.as_deref().is_some_and(is_listed))
        {
            return Err(unjudgeable(
                UnjudgeableReason::ListsWhatIsNoImage,
                Some(astray),
            ));
        }
        if images.is_empty() {
            return Err(unjudgeable(UnjudgeableReason::ListsNoImage, None));
        }
        Ok(images)
    }
}

/// What an index lists, at every depth.
#[derive(Default)]
struct Listing {
    images: Vec<PromotedImage>,
    /// Each with the digest of the image it says it attests.
    attestations: Vec<(Option<String>, ListedManifest)>,
}

impl<M: Manifests, D: JsonDocuments> ListedImages<M, D> {
    async fn listing(
        &self,
        source: &RepositoryName,
        index: &Digest,
    ) -> Result<Listing, PromotedImagesError> {
        let mut listing = Listing::default();
        let mut missing = Vec::new();
        let mut listed_so_far = 0;
        let mut left_to_read = MOST_ATTESTATION_READ;
        let index = ListedManifest {
            digest: index.clone(),
            platform: None,
        };
        let mut indexes = vec![(index, 1)];
        while let Some((index, depth)) = indexes.pop() {
            let IndexDocument { manifests } = self.document(&index).await?;
            listed_so_far += manifests.len();
            if listed_so_far > MOST_LISTED_MANIFESTS {
                return Err(unjudgeable(UnjudgeableReason::ListsTooMany, None));
            }
            for entry in manifests {
                let listed = entry.listed()?;
                let Some(kept) = self.kept(source, &listed.digest).await? else {
                    missing.push(listed);
                    continue;
                };
                if is_index(&kept) {
                    if depth == DEEPEST_INDEX {
                        return Err(unjudgeable(UnjudgeableReason::NestsTooDeep, None));
                    }
                    indexes.push((listed, depth + 1));
                    continue;
                }
                let manifest: ManifestDocument = self.document(&listed).await?;
                if manifest.declares_an_attestation() {
                    self.holds_statements(&manifest, &listed, &mut left_to_read)
                        .await?;
                    let attested = manifest.subject.map(|subject| subject.digest);
                    let attested = attested.or_else(|| entry.attested());
                    listing.attestations.push((attested, listed));
                } else if manifest.is_image() {
                    listing.images.push(PromotedImage {
                        digest: listed.digest.clone(),
                        aged_from: kept.aged_from,
                        listed: Some(listed),
                    });
                } else {
                    let reason = UnjudgeableReason::ListsWhatIsNoImage;
                    return Err(unjudgeable(reason, Some(listed)));
                }
            }
        }
        if !missing.is_empty() {
            return Err(PromotedImagesError::Unjudgeable(Box::new(Unjudgeable {
                reason: UnjudgeableReason::ListsWhatIsNotHeld,
                listed: None,
                missing,
            })));
        }
        Ok(listing)
    }

    async fn kept(
        &self,
        source: &RepositoryName,
        digest: &Digest,
    ) -> Result<Option<KeptManifest>, PromotedImagesError> {
        self.manifests
            .kept(source, digest)
            .await
            .map_err(unavailable)
    }

    async fn document<T: DeserializeOwned>(
        &self,
        listed: &ListedManifest,
    ) -> Result<T, PromotedImagesError> {
        let read = self.documents.read(&listed.digest, LARGEST_MANIFEST).await;
        let bytes = read
            .map_err(unavailable)?
            .ok_or_else(|| too_large(listed))?;
        serde_json::from_slice(&bytes).map_err(unavailable)
    }

    /// Refuses a manifest any layer of which is not an in-toto statement by its bytes, whatever it
    /// declares: a client may go by them too. What it reads is taken off `left_to_read`.
    async fn holds_statements(
        &self,
        manifest: &ManifestDocument,
        listed: &ListedManifest,
        left_to_read: &mut u64,
    ) -> Result<(), PromotedImagesError> {
        for layer in &manifest.layers {
            let digest = layer.digest.parse().map_err(unavailable)?;
            let at_most = LARGEST_ATTESTATION.min(*left_to_read);
            let read = self
                .documents
                .declared_type(&digest, at_most)
                .await
                .map_err(unavailable)?;
            *left_to_read -= read.length;
            match read.declared {
                DeclaredType::Of(kind) if STATEMENTS.contains(&kind.as_str()) => {}
                DeclaredType::TooLarge if at_most < LARGEST_ATTESTATION => {
                    return Err(unjudgeable(UnjudgeableReason::AttestationsTooLarge, None));
                }
                DeclaredType::TooLarge => {
                    let reason = UnjudgeableReason::AttestationTooLarge;
                    return Err(unjudgeable(reason, Some(listed.clone())));
                }
                DeclaredType::Of(_) | DeclaredType::None => {
                    let reason = UnjudgeableReason::ListsWhatIsNoImage;
                    return Err(unjudgeable(reason, Some(listed.clone())));
                }
            }
        }
        Ok(())
    }
}

fn too_large(listed: &ListedManifest) -> PromotedImagesError {
    let reason = UnjudgeableReason::ListsWhatIsTooLarge;
    unjudgeable(reason, Some(listed.clone()))
}

#[derive(Deserialize)]
pub(super) struct IndexDocument {
    #[serde(default)]
    pub(super) manifests: Vec<Entry>,
}

#[derive(Deserialize)]
pub(super) struct Entry {
    digest: String,
    platform: Option<EntryPlatform>,
    #[serde(default)]
    annotations: HashMap<String, String>,
}

#[derive(Deserialize)]
struct EntryPlatform {
    os: String,
    architecture: String,
    variant: Option<String>,
}

impl Entry {
    pub(super) fn listed(&self) -> Result<ListedManifest, PromotedImagesError> {
        let platform = self.platform.as_ref().map(|platform| Platform {
            os: platform.os.clone(),
            architecture: platform.architecture.clone(),
            variant: platform.variant.clone(),
        });
        Ok(ListedManifest {
            digest: self.digest.parse().map_err(unavailable)?,
            platform,
        })
    }

    /// Marked by buildkit as an attestation: enough to leave it out of a list, never to trust it.
    pub(super) fn is_marked_as_attestation(&self) -> bool {
        self.annotations
            .get("vnd.docker.reference.type")
            .is_some_and(|kind| kind == "attestation-manifest")
    }

    /// The image buildkit says an attestation is about, which it writes beside it in the index.
    fn attested(&self) -> Option<String> {
        self.annotations.get("vnd.docker.reference.digest").cloned()
    }
}

#[derive(Deserialize)]
struct ManifestDocument {
    config: Option<Content>,
    #[serde(default)]
    layers: Vec<Content>,
    subject: Option<Subject>,
}

#[derive(Deserialize)]
struct Content {
    #[serde(rename = "mediaType")]
    media_type: String,
    digest: String,
}

#[derive(Deserialize)]
struct Subject {
    digest: String,
}

impl ManifestDocument {
    /// Whether it declares attestations and nothing else.
    fn declares_an_attestation(&self) -> bool {
        !self.layers.is_empty() && self.layers.iter().all(|layer| layer.media_type == IN_TOTO)
    }

    fn is_image(&self) -> bool {
        self.config
            .as_ref()
            .is_some_and(|config| IMAGE_CONFIGS.contains(&config.media_type.as_str()))
    }
}

fn is_index(kept: &KeptManifest) -> bool {
    OCI_INDEX_TYPES.contains(&kept.media_type.as_str())
}

fn unjudgeable(reason: UnjudgeableReason, listed: Option<ListedManifest>) -> PromotedImagesError {
    PromotedImagesError::Unjudgeable(Box::new(Unjudgeable {
        reason,
        listed,
        missing: Vec::new(),
    }))
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> PromotedImagesError {
    PromotedImagesError::Unavailable(Box::new(error))
}
