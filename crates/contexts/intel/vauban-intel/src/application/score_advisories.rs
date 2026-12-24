use super::port::{AdvisoryReference, AdvisoryScoring, MatchingError, UnscoredAdvisory};
use crate::contract::BaseScore;
use crate::domain::Advisory;

/// How many advisories are read at a time.
const ADVISORIES_AT_A_TIME: i64 = 1_000;

/// When a scoring was requested, scores each advisory not scored yet from the record it was kept
/// from, and answers how many were; the findings are rebuilt if that changes what they carry.
pub async fn score_advisories_kept_before(
    scoring: &impl AdvisoryScoring,
) -> Result<usize, MatchingError> {
    let Some(request) = scoring.requested().await? else {
        return Ok(0);
    };
    let (mut after, mut scored) = (None, 0);
    loop {
        let page = scoring
            .unscored_following(after.as_ref(), ADVISORIES_AT_A_TIME)
            .await?;
        let Some(last) = page.last() else {
            break;
        };
        after = Some(last.advisory.clone());
        let scores: Vec<_> = page
            .into_iter()
            .filter_map(scored_from_its_record)
            .collect();
        scored += scoring.keep(&scores).await?;
    }
    scoring.answer(request).await?;
    Ok(scored)
}

fn scored_from_its_record(
    unscored: UnscoredAdvisory,
) -> Option<(AdvisoryReference, Option<BaseScore>)> {
    let score = Advisory::from_osv(&unscored.document).ok()?.score;
    Some((unscored.advisory, score))
}
