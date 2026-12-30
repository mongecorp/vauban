use super::holding_ranges::holding_ranges;
use super::port::{PackageKey, RangeInForce, RangesInForce};
use crate::contract::{ClaimedFindings, FindingsOfClaims, FindingsUnavailable, PublishedFinding};
use crate::domain::{AliasedFinding, Candidate, each_vulnerability_once};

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
        let mut claimed: Vec<(&String, Candidate, PackageKey)> = Vec::new();
        let mut uncompared = Vec::new();
        for purl in purls {
            match comparable(purl) {
                Some((candidate, key)) => {
                    if candidate.is_without_its_source() {
                        uncompared.push(purl.clone());
                    }
                    claimed.push((purl, candidate, key));
                }
                None => uncompared.push(purl.clone()),
            }
        }
        let mut keys: Vec<PackageKey> = claimed.iter().map(|(_, _, key)| key.clone()).collect();
        keys.sort();
        keys.dedup();
        let in_force = self
            .ranges
            .filed_in_force(&keys)
            .await
            .map_err(|error| FindingsUnavailable(Box::new(error)))?;
        let found: Vec<AliasedFinding> = claimed
            .iter()
            .flat_map(|(purl, candidate, _)| {
                holding_ranges(candidate, &in_force.ranges)
                    .into_iter()
                    .map(|held| finding(purl, held, held.filed.range.compares(candidate)))
            })
            .collect();
        let mut findings = each_vulnerability_once(found);
        findings.sort_by(|one, other| ordered(one).cmp(&ordered(other)));
        findings.dedup();
        Ok(FindingsOfClaims {
            advisory_set: in_force.advisory_set,
            findings,
            uncompared,
        })
    }
}

/// The candidate `purl` makes and the key its advisories are filed under, where it can be compared
/// with any.
fn comparable(purl: &str) -> Option<(Candidate, PackageKey)> {
    let candidate = Candidate::claimed(purl)?;
    let (ecosystem, package) = candidate.advisory_key()?;
    Some((candidate, PackageKey { ecosystem, package }))
}

/// What `held` finds in a component claimed as `purl`, which no layer holds.
fn finding(purl: &str, held: &RangeInForce, is_version_compared: bool) -> AliasedFinding {
    let filed = &held.filed;
    let finding = PublishedFinding {
        advisory: filed.advisory_id.clone(),
        feed: filed.feed.clone(),
        component: purl.to_owned(),
        path: String::new(),
        severity: filed.severity.clone(),
        scoring: filed.scoring,
        fixed_version: filed.range.upper.fixed_version().map(str::to_owned),
        is_version_compared,
        is_informational: held.is_informational,
    };
    AliasedFinding {
        finding,
        aliases: held.aliases.clone(),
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
