use std::collections::HashMap;

use vauban_identity_contract::Caller;
use vauban_storage::contract::Digest;

use super::port::{JsonDocuments, ManifestHolders, Placements, Repositories, RepositoryReading};
use super::promoted_images::IndexDocument;
use super::readable_placements::ReadablePlacements;
use crate::contract::{
    ArtefactPlacements, ImagesOfIndexes, ListedImage, ListedPlatform, Placement, PlacementsError,
};
use crate::domain::{LARGEST_MANIFEST, ListedManifest, MOST_LISTED_MANIFESTS, Upstream};

/// What an index lists: its first [`MOST_LISTED_MANIFESTS`] images, and how many it has in all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    pub images: Vec<IndexedImage>,
    pub count: usize,
}

/// An image an index lists, and where the caller may read that it is held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedImage {
    pub listed: ListedManifest,
    pub held_in: Vec<String>,
    /// The repositories that hold the index without it.
    pub not_held_in: Vec<Lacking>,
}

/// A repository holding an index without one of its images.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lacking {
    pub repository: String,
    /// The upstream it downloads the image from, once it is pulled; none where nothing would.
    pub downloads_from: Option<Upstream>,
}

/// The images of a multi-arch image, as far as the caller may read.
pub struct IndexedImages<P, R, A, H, D> {
    pub placements: ReadablePlacements<P, R, A>,
    pub holders: H,
    pub documents: D,
}

impl<P, R, A, H, D> IndexedImages<P, R, A, H, D>
where
    P: Placements,
    R: Repositories,
    A: RepositoryReading,
    H: ManifestHolders,
    D: JsonDocuments,
{
    /// The images `digest` lists, its attestations left out; none when it is no index, or none the
    /// caller may read.
    pub async fn of(
        &self,
        caller: &Caller,
        digest: &Digest,
    ) -> Result<Option<Listing>, PlacementsError> {
        let placements = self.placements.readable(caller, digest).await?;
        if !placements.first().is_some_and(Placement::is_index) {
            return Ok(None);
        }
        let mut holding_the_index = Vec::new();
        for placement in placements {
            let repository = self.placements.repository(&placement.repository).await?;
            holding_the_index.push(Lacking {
                downloads_from: repository
                    .and_then(|repository| repository.fetches_from().cloned()),
                repository: placement.repository,
            });
        }
        let (listed, count) = self.listed(digest).await?;
        let digests: Vec<Digest> = listed.iter().map(|image| image.digest.clone()).collect();
        let holders = self.holders.holders_of(&digests).await?;
        let readable = self.placements.readable_authorities(caller).await?;
        let mut held_in = HashMap::<String, Vec<String>>::new();
        for holder in holders {
            if readable.contains(&holder.authority) {
                let held_in = held_in.entry(holder.digest).or_default();
                held_in.push(holder.repository);
            }
        }
        let images = listed.into_iter().map(|listed| {
            let held_in = held_in.get(&listed.digest.to_string());
            let held_in = held_in.cloned().unwrap_or_default();
            let not_held_in = holding_the_index
                .iter()
                .filter(|holding| !held_in.contains(&holding.repository))
                .cloned()
                .collect();
            IndexedImage {
                listed,
                held_in,
                not_held_in,
            }
        });
        Ok(Some(Listing {
            images: images.collect(),
            count,
        }))
    }

    /// The first images `index` lists, and how many it has in all.
    async fn listed(
        &self,
        index: &Digest,
    ) -> Result<(Vec<ListedManifest>, usize), PlacementsError> {
        let read = self.documents.read(index, LARGEST_MANIFEST).await;
        let bytes = read
            .map_err(unreadable)?
            .ok_or_else(|| PlacementsError(format!("{index} is larger than an index is").into()))?;
        let document: IndexDocument = serde_json::from_slice(&bytes).map_err(unreadable)?;
        let entries = document.manifests.iter();
        let images: Vec<_> = entries
            .filter(|entry| !entry.is_marked_as_attestation())
            .collect();
        let shown = images.iter().take(MOST_LISTED_MANIFESTS);
        let listed = shown
            .map(|entry| entry.listed().map_err(unreadable))
            .collect::<Result<_, _>>()?;
        Ok((listed, images.len()))
    }
}

impl<P, R, A, H, D> ImagesOfIndexes for IndexedImages<P, R, A, H, D>
where
    P: Placements,
    R: Repositories,
    A: RepositoryReading,
    H: ManifestHolders,
    D: JsonDocuments,
{
    async fn images_of(
        &self,
        caller: &Caller,
        digest: &Digest,
    ) -> Result<Option<Vec<ListedImage>>, PlacementsError> {
        let Some(listing) = self.of(caller, digest).await? else {
            return Ok(None);
        };
        let images = listing.images.into_iter().map(|image| ListedImage {
            digest: image.listed.digest,
            is_held: !image.held_in.is_empty(),
            platform: image.listed.platform.map(|platform| ListedPlatform {
                os: platform.os,
                architecture: platform.architecture,
                variant: platform.variant,
            }),
        });
        Ok(Some(images.collect()))
    }
}

fn unreadable(error: impl std::error::Error + Send + Sync + 'static) -> PlacementsError {
    PlacementsError(Box::new(error))
}
