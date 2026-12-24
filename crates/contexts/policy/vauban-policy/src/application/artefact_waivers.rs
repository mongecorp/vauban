//! In each repository the caller may read that holds an artefact, the live waivers granted there
//! that cover one of its findings, as judging would apply them.

use time::OffsetDateTime;
use vauban_identity_contract::Caller;
use vauban_intel::contract::{AdvisoryRecords, ArtefactFindings, FindingsUnavailable};
use vauban_registry::contract::{ArtefactPlacements, Placement, PlacementsError};
use vauban_storage::contract::Digest;

use super::artefact_judging::judged_finding;
use super::port::{Waivers, WaiversError};
use super::reaching_waivers::reaching;
use crate::domain::{Finding, Waiver};

#[derive(Debug, thiserror::Error)]
pub enum ArtefactWaiversError {
    #[error(transparent)]
    Placements(#[from] PlacementsError),
    #[error(transparent)]
    Findings(#[from] FindingsUnavailable),
    #[error(transparent)]
    Waivers(#[from] WaiversError),
}

/// The waivers that suppress some of the artefact's findings in one repository.
#[derive(Debug, Clone, PartialEq)]
pub struct RepositoryWaivers {
    pub repository: String,
    pub waivers: Vec<CoveringWaiver>,
}

/// A live waiver, and the findings it covers.
#[derive(Debug, Clone, PartialEq)]
pub struct CoveringWaiver {
    pub waiver: Waiver,
    pub covers: Vec<Finding>,
}

/// One entry per repository the caller may read that holds the artefact; none alike when it may
/// read none of them and when none holds it.
pub async fn artefact_waivers(
    placements: &impl ArtefactPlacements,
    findings: &(impl ArtefactFindings + AdvisoryRecords),
    waivers: &impl Waivers,
    caller: &Caller,
    digest: &Digest,
    now: OffsetDateTime,
) -> Result<Option<Vec<RepositoryWaivers>>, ArtefactWaiversError> {
    let readable = placements.readable(caller, digest).await?;
    if readable.is_empty() {
        return Ok(None);
    }
    let artefact = digest.to_string();
    let found: Vec<Finding> = findings
        .of(&artefact)
        .await?
        .into_iter()
        .map(judged_finding)
        .collect();
    let advisories: Vec<String> = found
        .iter()
        .map(|finding| finding.advisory.clone())
        .collect();
    let live = reaching(waivers.live(now).await?, findings, &advisories).await?;
    Ok(Some(
        readable
            .into_iter()
            .map(|placement| in_placement(&artefact, placement, &found, &live, now))
            .collect(),
    ))
}

fn in_placement(
    artefact: &str,
    placement: Placement,
    found: &[Finding],
    live: &[Waiver],
    now: OffsetDateTime,
) -> RepositoryWaivers {
    let waivers = live
        .iter()
        .filter_map(|waiver| {
            let covers: Vec<Finding> = found
                .iter()
                .filter(|finding| {
                    waiver.covers(
                        artefact,
                        &placement.repository,
                        placement.authority,
                        finding,
                        now,
                    )
                })
                .cloned()
                .collect();
            (!covers.is_empty()).then(|| CoveringWaiver {
                waiver: waiver.clone(),
                covers,
            })
        })
        .collect();
    RepositoryWaivers {
        repository: placement.repository,
        waivers,
    }
}
