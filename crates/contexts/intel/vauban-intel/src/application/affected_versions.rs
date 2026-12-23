use std::collections::HashMap;

use vauban_composition::contract::{ComponentsNamed, PackageName};

use super::holding_ranges::holding_ranges;
use super::port::{AffectedVersion, FiledRange, MatchingError};
use crate::domain::{Candidate, package_named};

/// Each component version `ranges` affect, decided once however many artefacts hold it.
pub(super) async fn affected_versions(
    components: &impl ComponentsNamed,
    ranges: &[FiledRange],
) -> Result<Vec<AffectedVersion>, MatchingError> {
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
    let mut affected = Vec::new();
    for named in components.components_named(&packages).await? {
        let candidate = Candidate::from(&named.component);
        let Some((ecosystem, package)) = candidate.advisory_key() else {
            continue;
        };
        let filed = filed_under
            .get(&(ecosystem.as_str(), package.as_str()))
            .into_iter()
            .flatten()
            .copied();
        for filed in holding_ranges(&candidate, filed) {
            let is_version_compared = filed.range.compares(&candidate);
            affected.push(AffectedVersion {
                component: named.handle,
                feed: filed.feed.clone(),
                advisory_id: filed.advisory_id.clone(),
                severity: filed.severity.clone(),
                scoring: filed.scoring,
                fixed_version: filed.range.upper.fixed_version().map(str::to_owned),
                is_version_compared,
            });
        }
    }
    affected.sort();
    affected.dedup();
    Ok(affected)
}
