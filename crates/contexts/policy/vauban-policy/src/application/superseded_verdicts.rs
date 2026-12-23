use time::{Duration, OffsetDateTime};

use super::port::{SupersededVerdicts, SupersededVerdictsError};

/// How long a verdict stays once superseded: the release before this one may still judge by it.
const KEPT_ONCE_SUPERSEDED: Duration = Duration::DAY;

/// How many verdicts are read at a time, so that no pull waits for a removal.
const VERDICTS_AT_A_TIME: i64 = 5_000;

/// Removes the verdicts a newer one took the place of over a day before `now`; how many went.
pub async fn remove_superseded_verdicts(
    verdicts: &impl SupersededVerdicts,
    now: OffsetDateTime,
) -> Result<u64, SupersededVerdictsError> {
    let superseded_before = now - KEPT_ONCE_SUPERSEDED;
    let mut removed = 0;
    let mut after = None;
    loop {
        let page = verdicts
            .remove_among(after.as_ref(), VERDICTS_AT_A_TIME, superseded_before)
            .await?;
        removed += page.removed;
        if page.last.is_none() {
            return Ok(removed);
        }
        after = page.last;
    }
}
