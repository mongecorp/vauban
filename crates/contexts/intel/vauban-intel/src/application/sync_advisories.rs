use time::OffsetDateTime;

use super::port::{AdvisorySets, AdvisorySetsError, FeedError, FeedSource};
use crate::domain::Advisory;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncReport {
    pub advisory_set: i64,
    /// Records that were not OSV, and so were not kept.
    pub rejected: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    #[error(transparent)]
    Feed(#[from] FeedError),
    #[error(transparent)]
    AdvisorySets(#[from] AdvisorySetsError),
}

/// Brings every feed in `feeds` up to `source`'s vintage, as one advisory set (VFR-11).
pub async fn sync_advisories(
    sets: &impl AdvisorySets,
    source: &impl FeedSource,
    feeds: &[String],
    now: OffsetDateTime,
) -> Result<SyncReport, SyncError> {
    let set = sets.open().await?;
    let mut rejected = 0;
    for feed in feeds {
        for batch in source.records(feed)? {
            let (advisories, unreadable): (Vec<_>, Vec<_>) = batch?
                .iter()
                .map(|record| Advisory::from_osv(record))
                .partition(Result::is_ok);
            rejected += unreadable.len();
            let advisories: Vec<_> = advisories.into_iter().flatten().collect();
            sets.record(set, feed, &advisories).await?;
        }
        sets.refreshed(feed, now).await?;
    }
    Ok(SyncReport {
        advisory_set: sets.commit(set).await?,
        rejected,
    })
}
