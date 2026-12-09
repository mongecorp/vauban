use vauban_composition::contract::{PackageName, PackageOccurrences};

use super::match_artefact::finding;
use super::port::{
    AdvisorySetDeltas, ChangedAdvisories, FindingsByAdvisory, MatchingError, MatchingTurns,
};
use crate::domain::{Candidate, Finding, package_named};

/// An advisory set whose delta was matched, and the artefacts whose findings it changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rematched {
    pub advisory_set: i64,
    pub touched: Vec<String>,
}

/// Matches each committed set's changed advisories across every recorded artefact, oldest set
/// first; running a set's delta again changes nothing.
pub async fn rematch_advisories(
    deltas: &impl AdvisorySetDeltas,
    occurrences: &impl PackageOccurrences,
    findings: &impl FindingsByAdvisory,
    turns: &impl MatchingTurns,
) -> Result<Vec<Rematched>, MatchingError> {
    let mut rematched = Vec::new();
    for set in deltas.unmatched().await? {
        let _turn = turns.exclusive().await?;
        let changed = deltas.changed_in(set).await?;
        let matched = matched(occurrences, &changed).await?;
        let touched = findings
            .replace_advisories(&changed.advisories, &matched)
            .await?;
        deltas.rematched(set, changed.as_of).await?;
        rematched.push(Rematched {
            advisory_set: set,
            touched,
        });
    }
    Ok(rematched)
}

/// What the changed advisories find: candidates selected by package, containment decided per
/// ecosystem.
async fn matched(
    occurrences: &impl PackageOccurrences,
    changed: &ChangedAdvisories,
) -> Result<Vec<Finding>, MatchingError> {
    let mut packages: Vec<PackageName> = changed
        .ranges
        .iter()
        .filter_map(|filed| package_named(&filed.range.ecosystem, &filed.range.package))
        .collect();
    packages.sort();
    packages.dedup();
    let mut matched = Vec::new();
    for found in occurrences.named(&packages).await? {
        let candidate = Candidate::from(&found.occurrence.component);
        for filed in &changed.ranges {
            if filed.range.affects(&candidate) {
                matched.push(finding(&found.artefact_digest, &found.occurrence, filed));
            }
        }
    }
    matched.sort();
    matched.dedup();
    Ok(matched)
}
