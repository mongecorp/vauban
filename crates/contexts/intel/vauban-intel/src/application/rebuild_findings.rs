use vauban_composition::contract::PackageOccurrences;

use super::port::{FindingsRebuilds, MatchingError, MatchingTurns, PackageKey, RangesInOrder};
use super::rematch_advisories::matched;

/// How many packages' ranges are matched against the corpus at a time.
const PACKAGES_AT_A_TIME: i64 = 1_000;

/// A rebuild of the finding projection, and how many findings it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rebuilt {
    pub findings: usize,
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
    let mut findings = 0;
    let mut after = None;
    loop {
        let batch = ranges.following(after.as_ref(), PACKAGES_AT_A_TIME).await?;
        let Some(last) = batch.last() else {
            break;
        };
        after = Some(PackageKey {
            ecosystem: last.range.ecosystem.clone(),
            package: last.range.package.clone(),
        });
        let found = matched(occurrences, &batch).await?;
        findings += found.len();
        rebuilds.keep(&found).await?;
    }
    rebuilds.swap(request).await?;
    Ok(Some(Rebuilt { findings }))
}
