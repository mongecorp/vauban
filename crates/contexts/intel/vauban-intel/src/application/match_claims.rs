use super::port::{FiledRange, PackageKey, RangesInForce};
use crate::contract::{ClaimedFindings, FindingsOfClaims, FindingsUnavailable, PublishedFinding};
use crate::domain::Candidate;

/// Claims matched as an artefact's components are, against the ranges of the set in force.
pub struct ClaimsMatching<R> {
    ranges: R,
}

impl<R> ClaimsMatching<R> {
    pub fn new(ranges: R) -> Self {
        Self { ranges }
    }
}

impl<R: RangesInForce> ClaimedFindings for ClaimsMatching<R> {
    async fn findings_claimed(
        &self,
        purls: &[String],
    ) -> Result<FindingsOfClaims, FindingsUnavailable> {
        let claimed: Vec<(&String, Candidate)> = purls
            .iter()
            .filter_map(|purl| Some((purl, Candidate::claimed(purl)?)))
            .collect();
        let mut keys: Vec<PackageKey> = claimed
            .iter()
            .filter_map(|(_, candidate)| candidate.advisory_key())
            .map(|(ecosystem, package)| PackageKey { ecosystem, package })
            .collect();
        keys.sort();
        keys.dedup();
        let in_force = self
            .ranges
            .filed_in_force(&keys)
            .await
            .map_err(|error| FindingsUnavailable(Box::new(error)))?;
        let mut findings: Vec<PublishedFinding> = claimed
            .iter()
            .flat_map(|(purl, candidate)| {
                in_force
                    .ranges
                    .iter()
                    .filter(|filed| filed.range.affects(candidate))
                    .map(|filed| finding(purl, filed))
            })
            .collect();
        findings.sort_by(|one, other| ordered(one).cmp(&ordered(other)));
        findings.dedup();
        Ok(FindingsOfClaims {
            advisory_set: in_force.advisory_set,
            findings,
        })
    }
}

/// What `filed` finds in a component claimed as `purl`, which no layer holds.
fn finding(purl: &str, filed: &FiledRange) -> PublishedFinding {
    PublishedFinding {
        advisory: filed.advisory_id.clone(),
        feed: filed.feed.clone(),
        component: purl.to_owned(),
        path: String::new(),
        severity: filed.severity.clone(),
        fixed_version: filed.range.upper.fixed_version().map(str::to_owned),
    }
}

/// The order matching keeps findings in.
fn ordered(finding: &PublishedFinding) -> (&str, &str, &str, &str) {
    (
        &finding.component,
        &finding.path,
        &finding.feed,
        &finding.advisory,
    )
}
