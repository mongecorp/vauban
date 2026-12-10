//! What an artefact is made of, for a caller who may read it somewhere.

use vauban_identity_contract::Caller;
use vauban_registry::contract::{ArtefactPlacements, PlacementsError};
use vauban_storage::contract::Digest;

use crate::contract::{ArtefactCompositions, CompositionQuality, Occurrence, ReadModelError};

#[derive(Debug, thiserror::Error)]
pub enum ArtefactCompositionError {
    #[error(transparent)]
    Placements(#[from] PlacementsError),
    #[error(transparent)]
    ReadModel(#[from] ReadModelError),
}

/// The composition recorded for an artefact; `quality` is `None` until it is recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtefactComposition {
    pub quality: Option<CompositionQuality>,
    pub occurrences: Vec<Occurrence>,
}

/// None alike when the caller may read the artefact nowhere and when no repository holds it.
pub async fn artefact_composition(
    placements: &impl ArtefactPlacements,
    compositions: &impl ArtefactCompositions,
    caller: &Caller,
    digest: &Digest,
) -> Result<Option<ArtefactComposition>, ArtefactCompositionError> {
    if placements.readable(caller, digest).await?.is_empty() {
        return Ok(None);
    }
    let digest = digest.to_string();
    Ok(Some(ArtefactComposition {
        quality: compositions.quality(&digest).await?,
        occurrences: compositions.occurrences(&digest).await?,
    }))
}
