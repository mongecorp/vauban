//! The findings of an artefact, for a caller who may read it somewhere.

use std::collections::{HashMap, HashSet};

use vauban_identity_contract::Caller;
use vauban_registry::contract::{ArtefactPlacements, PlacementsError};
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
}

/// None alike when the caller may read the artefact nowhere and when no repository holds it.
pub async fn artefact_findings(
    placements: &impl ArtefactPlacements,
    findings: &impl ArtefactFindings,
    compared: &impl ComparedComponents,
    about: &(impl CveOfAdvisories + FeedsNoLongerSynced),
    caller: &Caller,
    digest: &Digest,
) -> Result<Option<FindingsRead>, ArtefactFindingsError> {
    if placements.readable(caller, digest).await?.is_empty() {
        return Ok(None);
    }
    let digest = digest.to_string();
    let findings = findings.of(&digest).await?;
    let advisories: HashSet<AdvisoryReference> = findings
        .iter()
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
    }))
}
