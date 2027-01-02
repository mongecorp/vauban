use std::collections::HashSet;

use crate::contract::PublishedFinding;

/// A finding, and the other ids its advisory names the same vulnerability by.
pub struct AliasedFinding {
    pub finding: PublishedFinding,
    pub aliases: Vec<String>,
}

/// Each vulnerability `found` in a component once: one RustSec and GitHub both file is read as
/// GitHub files it, which states a severity in words.
pub fn each_vulnerability_once(found: Vec<AliasedFinding>) -> Vec<PublishedFinding> {
    let filed_by_github: HashSet<(String, String, String, String)> = found
        .iter()
        .filter(|found| found.finding.advisory.starts_with("GHSA-"))
        .map(|found| filed_as(&found.finding, &found.finding.advisory))
        .collect();
    found
        .into_iter()
        .filter(|AliasedFinding { finding, aliases }| {
            !finding.advisory.starts_with("RUSTSEC-")
                || !aliases
                    .iter()
                    .any(|alias| filed_by_github.contains(&filed_as(finding, alias)))
        })
        .map(|found| found.finding)
        .collect()
}

fn filed_as(finding: &PublishedFinding, advisory: &str) -> (String, String, String, String) {
    (
        finding.component.clone(),
        finding.path.clone(),
        finding.feed.clone(),
        advisory.to_owned(),
    )
}
