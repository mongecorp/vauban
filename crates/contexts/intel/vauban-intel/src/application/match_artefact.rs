use vauban_composition::contract::{ArtefactCompositions, Occurrence};

use super::port::{FiledRange, Findings, MatchArtefact, MatchingError, MatchingTurns, RangesByKey};
use crate::domain::{Candidate, Finding};

/// The artefact's findings, from its composition and the advisories kept: the same
/// inputs always give the same findings.
pub async fn match_artefact(
    compositions: &impl ArtefactCompositions,
    ranges: &impl RangesByKey,
    findings: &impl Findings,
    turns: &impl MatchingTurns,
    digest: &str,
    facts_version: i64,
) -> Result<(), MatchingError> {
    let _turn = turns.shared().await?;
    let mut matched = Vec::new();
    for occurrence in compositions.occurrences(digest).await? {
        let candidate = Candidate::from(&occurrence.component);
        let Some((ecosystem, package)) = candidate.advisory_key() else {
            continue;
        };
        for filed in ranges.filed_under(&ecosystem, &package).await? {
            if filed.range.affects(&candidate) {
                let is_version_compared = filed.range.compares(&candidate);
                matched.push(finding(digest, &occurrence, &filed, is_version_compared));
            }
        }
    }
    matched.sort_by(|one, other| {
        if one.is_same_finding_as(other) {
            other.is_version_compared.cmp(&one.is_version_compared)
        } else {
            one.cmp(other)
        }
    });
    matched.dedup_by(|later, kept| later.is_same_finding_as(kept));
    findings.replace(digest, facts_version, &matched).await
}

/// What `filed` finds in the artefact at `occurrence`.
fn finding(
    digest: &str,
    occurrence: &Occurrence,
    filed: &FiledRange,
    is_version_compared: bool,
) -> Finding {
    Finding {
        artefact_digest: digest.to_owned(),
        component_purl: occurrence.component.purl.clone(),
        path: occurrence.path.clone(),
        feed: filed.feed.clone(),
        advisory_id: filed.advisory_id.clone(),
        severity: filed.severity.clone(),
        scoring: filed.scoring,
        fixed_version: if is_version_compared {
            filed.range.upper.fixed_version().map(str::to_owned)
        } else {
            None
        },
        is_version_compared,
    }
}

/// Matching as composed over its out-ports, answering the in-port.
pub struct ArtefactMatching<C, R, F, T> {
    pub compositions: C,
    pub ranges: R,
    pub findings: F,
    pub turns: T,
}

impl<C: ArtefactCompositions, R: RangesByKey, F: Findings, T: MatchingTurns> MatchArtefact
    for ArtefactMatching<C, R, F, T>
{
    async fn match_artefact(&self, digest: &str, facts_version: i64) -> Result<(), MatchingError> {
        match_artefact(
            &self.compositions,
            &self.ranges,
            &self.findings,
            &self.turns,
            digest,
            facts_version,
        )
        .await
    }
}
