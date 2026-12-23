//! The findings of an artefact, for a caller who may read it somewhere.

use vauban_identity_contract::Caller;
use vauban_registry::contract::{ArtefactPlacements, PlacementsError};
use vauban_storage::contract::Digest;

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
    /// None where no component is recorded of it.
    pub comparison: Option<Comparison>,
}

/// None alike when the caller may read the artefact nowhere and when no repository holds it.
pub async fn artefact_findings(
    placements: &impl ArtefactPlacements,
    findings: &impl ArtefactFindings,
    compared: &impl ComparedComponents,
    caller: &Caller,
    digest: &Digest,
) -> Result<Option<FindingsRead>, ArtefactFindingsError> {
    if placements.readable(caller, digest).await?.is_empty() {
        return Ok(None);
    }
    let digest = digest.to_string();
    Ok(Some(FindingsRead {
        findings: findings.of(&digest).await?,
        comparison: compared.comparison(&digest).await?,
    }))
}
