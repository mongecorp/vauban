//! The waivers in force, each naming too what is found that comes from its advisory alone.

use vauban_intel::contract::{AdvisoryRecords, FindingsUnavailable};

use super::waivers::named_advisories;
use crate::domain::{ArtefactFacts, Waiver};

/// `waivers`, each reaching those of the advisories `found` that it covers; asked of `advisories`
/// only where one of them may.
pub(super) async fn reaching(
    waivers: Vec<Waiver>,
    advisories: &impl AdvisoryRecords,
    found: &[String],
) -> Result<Vec<Waiver>, FindingsUnavailable> {
    if found.is_empty() || !waivers.iter().any(|waiver| waiver.covers_upstream) {
        return Ok(waivers);
    }
    let named = named_advisories(&advisories.recorded(found).await?);
    Ok(waivers
        .into_iter()
        .map(|waiver| waiver.reaching(&named))
        .collect())
}

/// `facts` with the waivers that may cover its findings alone, each reaching those it covers.
pub(super) async fn with_waivers_reaching(
    facts: ArtefactFacts,
    advisories: &impl AdvisoryRecords,
) -> Result<ArtefactFacts, FindingsUnavailable> {
    let (artefact, repository) = (&facts.artefact, &facts.repository);
    let within = facts
        .waivers
        .iter()
        .filter(|waiver| waiver.is_within(artefact, repository, facts.authority))
        .cloned()
        .collect();
    let mut found: Vec<String> = facts
        .findings
        .iter()
        .map(|finding| finding.advisory.clone())
        .collect();
    found.sort();
    found.dedup();
    let waivers = reaching(within, advisories, &found).await?;
    Ok(ArtefactFacts { waivers, ..facts })
}
