//! The findings of an artefact, for a caller who may read it somewhere.

use std::collections::{HashMap, HashSet};

use vauban_identity_contract::Caller;
use vauban_registry::contract::{
    ArtefactPlacements, ImagesOfIndexes, ListedImage, PlacementsError,
};
use vauban_storage::contract::Digest;

use super::port::{AdvisoryReference, CveOfAdvisories, FeedsNoLongerSynced};
use crate::contract::{
    ArtefactFindings, ComparedComponents, Comparison, FindingsUnavailable, PublishedFinding,
};

#[derive(Debug, thiserror::Error)]
pub enum ArtefactFindingsError {
    #[error(transparent)]
    Placements(#[from] PlacementsError),
    #[error(transparent)]
    Findings(#[from] FindingsUnavailable),
}

/// An artefact's findings, and how much of it they answer for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingsRead {
    pub findings: Vec<PublishedFinding>,
    /// The CVE each advisory found is about, where it is about one alone.
    pub cves: HashMap<AdvisoryReference, String>,
    pub feeds_no_longer_synced: HashSet<String>,
    /// None where no component is recorded of it.
    pub comparison: Option<Comparison>,
    /// Each image it lists, as far as the caller may read; none where it is no index.
    pub images: Option<Vec<ImageRead>>,
}

/// An image an index lists, and its own findings where a repository the caller may read holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRead {
    pub image: ListedImage,
    pub findings: Vec<PublishedFinding>,
    /// None where no component is recorded of it.
    pub comparison: Option<Comparison>,
}

/// None alike when the caller may read the artefact nowhere and when no repository holds it.
pub async fn artefact_findings(
    placements: &impl ArtefactPlacements,
    images: &impl ImagesOfIndexes,
    findings: &impl ArtefactFindings,
    compared: &impl ComparedComponents,
    about: &(impl CveOfAdvisories + FeedsNoLongerSynced),
    caller: &Caller,
    digest: &Digest,
) -> Result<Option<FindingsRead>, ArtefactFindingsError> {
    let held = placements.readable(caller, digest).await?;
    let Some(held) = held.first() else {
        return Ok(None);
    };
    let images = match held.is_index() {
        true => images.images_of(caller, digest).await?,
        false => None,
    };
    let images = match images {
        Some(listed) => Some(images_read(listed, findings, compared).await?),
        None => None,
    };
    let digest = digest.to_string();
    let findings = findings.of(&digest).await?;
    let of_images = images
        .iter()
        .flatten()
        .flat_map(|image: &ImageRead| &image.findings);
    let advisories: HashSet<AdvisoryReference> = findings
        .iter()
        .chain(of_images)
        .map(|finding| AdvisoryReference {
            feed: finding.feed.clone(),
            id: finding.advisory.clone(),
        })
        .collect();
    let advisories: Vec<AdvisoryReference> = advisories.into_iter().collect();
    Ok(Some(FindingsRead {
        cves: about.cve_of(&advisories).await?,
        feeds_no_longer_synced: about.no_longer_synced().await?,
        findings,
        comparison: compared.comparison(&digest).await?,
        images,
    }))
}

/// Each image of `listed` with what is found in it; one held nowhere the caller may read is asked
/// nothing about, so that nothing tells it is held elsewhere.
async fn images_read(
    listed: Vec<ListedImage>,
    findings: &impl ArtefactFindings,
    compared: &impl ComparedComponents,
) -> Result<Vec<ImageRead>, FindingsUnavailable> {
    let held: Vec<String> = listed
        .iter()
        .filter(|image| image.is_held)
        .map(|image| image.digest.to_string())
        .collect();
    let found = findings.of_among(&held).await?;
    let mut read = Vec::with_capacity(listed.len());
    for image in listed {
        let digest = image.digest.to_string();
        read.push(ImageRead {
            findings: found.get(&digest).cloned().unwrap_or_default(),
            comparison: match image.is_held {
                true => compared.comparison(&digest).await?,
                false => None,
            },
            image,
        });
    }
    Ok(read)
}
