use std::collections::HashMap;
use std::time::{Duration, Instant};

use vauban_composition::contract::{ComponentsNamed, PackageName};

use super::port::{
    AffectedVersion, FiledRange, FindingsRebuilds, MatchingError, MatchingTurns, PackageKey,
    RangesInOrder,
};
use crate::domain::{Candidate, package_named};

/// How many packages' ranges are matched against the corpus at a time.
const PACKAGES_AT_A_TIME: i64 = 1_000;

/// A rebuild of the finding projection, how many findings it holds, and how long each phase took.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rebuilt {
    pub findings: usize,
    pub phases: Vec<Phase>,
}

/// One phase of a rebuild: matching the corpus, writing the findings, or swapping them in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Phase {
    pub name: &'static str,
    pub took: Duration,
}

/// When a rebuild was requested, matches every advisory kept against the whole corpus, writes
/// the findings beside those in use and swaps them in.
pub async fn rebuild_findings(
    rebuilds: &impl FindingsRebuilds,
    ranges: &impl RangesInOrder,
    components: &impl ComponentsNamed,
    turns: &impl MatchingTurns,
) -> Result<Option<Rebuilt>, MatchingError> {
    let Some(request) = rebuilds.requested().await? else {
        return Ok(None);
    };
    let _turn = turns.exclusive().await?;
    rebuilds.begin().await?;
    let (mut matching, mut writing) = (Duration::ZERO, Duration::ZERO);
    let mut findings = 0;
    let mut after = None;
    loop {
        let started = Instant::now();
        let batch = ranges.following(after.as_ref(), PACKAGES_AT_A_TIME).await?;
        let Some(last) = batch.last() else {
            break;
        };
        after = Some(PackageKey {
            ecosystem: last.range.ecosystem.clone(),
            package: last.range.package.clone(),
        });
        let affected = affected_versions(components, &batch).await?;
        matching += started.elapsed();
        let started = Instant::now();
        findings += rebuilds.keep(&affected).await?;
        writing += started.elapsed();
    }
    let started = Instant::now();
    rebuilds.swap(request).await?;
    let phases = vec![
        Phase {
            name: "matched",
            took: matching,
        },
        Phase {
            name: "written",
            took: writing,
        },
        Phase {
            name: "swapped",
            took: started.elapsed(),
        },
    ];
    Ok(Some(Rebuilt { findings, phases }))
}

/// Each component version `ranges` affect, decided once however many artefacts hold it.
async fn affected_versions(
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
        for filed in filed_under
            .get(&(ecosystem.as_str(), package.as_str()))
            .into_iter()
            .flatten()
            .filter(|filed| filed.range.affects(&candidate))
        {
            affected.push(AffectedVersion {
                component: named.handle,
                feed: filed.feed.clone(),
                advisory_id: filed.advisory_id.clone(),
                severity: filed.severity.clone(),
                fixed_version: filed.range.upper.fixed_version().map(str::to_owned),
            });
        }
    }
    affected.sort();
    affected.dedup();
    Ok(affected)
}
