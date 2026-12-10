//! The findings of an artefact, for a caller who may read it somewhere.

use vauban_identity_contract::Caller;
use vauban_registry::contract::{ArtefactPlacements, PlacementsError};
use vauban_storage::contract::Digest;

use crate::contract::{ArtefactFindings, FindingsUnavailable, PublishedFinding};

#[derive(Debug, thiserror::Error)]
pub enum ArtefactFindingsError {
    #[error(transparent)]
    Placements(#[from] PlacementsError),
    #[error(transparent)]
    Findings(#[from] FindingsUnavailable),
}

/// None alike when the caller may read the artefact nowhere and when no repository holds it.
pub async fn artefact_findings(
    placements: &impl ArtefactPlacements,
    findings: &impl ArtefactFindings,
    caller: &Caller,
    digest: &Digest,
) -> Result<Option<Vec<PublishedFinding>>, ArtefactFindingsError> {
    if placements.readable(caller, digest).await?.is_empty() {
        return Ok(None);
    }
    Ok(Some(findings.of(&digest.to_string()).await?))
}
