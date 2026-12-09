use std::collections::HashMap;

use vauban_composition::contract::{PackageName, PackageOccurrences};

use super::match_artefact::finding;
use super::port::{
    AdvisorySetDeltas, FiledRange, FindingsByAdvisory, MatchingError, MatchingTurns,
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
        let matched = matched(occurrences, &changed.ranges).await?;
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

/// What `ranges` find: candidates selected by package, containment decided per ecosystem.
pub(super) async fn matched(
    occurrences: &impl PackageOccurrences,
    ranges: &[FiledRange],
) -> Result<Vec<Finding>, MatchingError> {
    let mut packages: Vec<PackageName> = ranges
        .iter()
        .filter_map(|filed| package_named(&filed.range.ecosystem, &filed.range.package))
        .collect();
    packages.sort();
    packages.dedup();
    let mut filed_under: HashMap<(&str, &str), Vec<&FiledRange>> = HashMap::new();
    for filed in ranges {
        filed_under
            .entry((&filed.range.ecosystem, &filed.range.package))
            .or_default()
            .push(filed);
    }
    let mut matched = Vec::new();
    for found in occurrences.named(&packages).await? {
        let candidate = Candidate::from(&found.occurrence.component);
        let Some((ecosystem, package)) = candidate.advisory_key() else {
            continue;
        };
        for filed in filed_under
            .get(&(ecosystem.as_str(), package.as_str()))
            .into_iter()
            .flatten()
        {
            if filed.range.affects(&candidate) {
                matched.push(finding(&found.artefact_digest, &found.occurrence, filed));
            }
        }
    }
    matched.sort();
    matched.dedup();
    Ok(matched)
}
