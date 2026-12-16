use std::time::{Duration, Instant};

use vauban_composition::contract::PackageOccurrences;

use super::port::{FindingsRebuilds, MatchingError, MatchingTurns, PackageKey, RangesInOrder};
use super::rematch_advisories::matched;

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
    occurrences: &impl PackageOccurrences,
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
        let found = matched(occurrences, &batch).await?;
        matching += started.elapsed();
        findings += found.len();
        let started = Instant::now();
        rebuilds.keep(&found).await?;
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
