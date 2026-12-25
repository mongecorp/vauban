//! What an artefact is made of, for a caller who may read it somewhere.

use vauban_identity_contract::Caller;
use vauban_registry::contract::{ArtefactPlacements, PlacementsError};
use vauban_storage::contract::Digest;

use crate::contract::{
    ArtefactCompositions, AwaitedCompositions, CompositionQuality, Occurrence, ReadModelError,
    Uncomposed,
};

#[derive(Debug, thiserror::Error)]
pub enum ArtefactCompositionError {
    #[error(transparent)]
    Placements(#[from] PlacementsError),
    #[error(transparent)]
    ReadModel(#[from] ReadModelError),
}

/// The composition recorded for an artefact; `quality` says why when none is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtefactComposition {
    pub quality: Result<CompositionQuality, Uncomposed>,
    pub occurrences: Vec<Occurrence>,
}

/// None alike when the caller may read the artefact nowhere and when no repository holds it.
pub async fn artefact_composition(
    placements: &impl ArtefactPlacements,
    compositions: &impl ArtefactCompositions,
    awaited: &impl AwaitedCompositions,
    caller: &Caller,
    digest: &Digest,
) -> Result<Option<ArtefactComposition>, ArtefactCompositionError> {
    if placements.readable(caller, digest).await?.is_empty() {
        return Ok(None);
    }
    let named = digest.to_string();
    let quality = match compositions.quality(&named).await? {
        Some(quality) => Ok(quality),
        None => Err(awaited.why_uncomposed(digest).await?),
    };
    Ok(Some(ArtefactComposition {
        quality,
        occurrences: compositions.occurrences(&named).await?,
    }))
}
