use time::OffsetDateTime;
use vauban_intel::contract::CurrentAdvisorySet;

use super::port::{ExpiredVerdicts, Policies, UnjudgedArtefacts};
use super::{HOLDINGS_AT_A_TIME, RejudgingError};

/// Leaves to `unjudged` the artefacts whose verdicts have ended, and answers how many. Those
/// an earlier release kept without an end are ended first, where time can change them. Those
/// refused for old advisory data wait until it is refreshed: until then the answer is the same. None
/// is left again while those left before still wait.
pub async fn judge_expired_again(
    expired: &impl ExpiredVerdicts,
    policies: &impl Policies,
    advisory_set: &impl CurrentAdvisorySet,
    unjudged: &impl UnjudgedArtefacts,
    now: OffsetDateTime,
) -> Result<usize, RejudgingError> {
    let (_, policy) = policies.current().await.map_err(failed)?;
    if policy.changes_with_time() {
        expired.end_those_of_unknown_end().await?;
    }
    if expired.are_awaited().await? {
        return Ok(0);
    }
    let refreshed_at = advisory_set.refreshed_at().await.map_err(failed)?;
    let refreshed_at = refreshed_at.unwrap_or(OffsetDateTime::UNIX_EPOCH);
    let left_alone = policy.refusing_for_old_advisory_data(refreshed_at, now);
    let artefacts = expired.expired(&left_alone).await?;
    for together in artefacts.chunks(HOLDINGS_AT_A_TIME) {
        unjudged.judge_later(together).await?;
    }
    Ok(artefacts.len())
}

fn failed(error: impl std::error::Error + Send + Sync + 'static) -> RejudgingError {
    RejudgingError(Box::new(error))
}
