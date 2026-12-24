use std::future::Future;

use time::OffsetDateTime;

/// The advisory set findings are matched against now, as other contexts read it.
pub trait CurrentAdvisorySet: Send + Sync {
    /// The last committed advisory set: 0 before the first.
    fn version(&self) -> impl Future<Output = Result<i64, AdvisorySetUnavailable>> + Send;

    /// When the least recently refreshed feed was last refreshed: `None` before the first sync.
    fn refreshed_at(
        &self,
    ) -> impl Future<Output = Result<Option<OffsetDateTime>, AdvisorySetUnavailable>> + Send;
}

/// What a committed advisory set changed, as other contexts read it.
pub trait AdvisorySetChanges: Send + Sync {
    /// `None` for a set never committed.
    fn of(
        &self,
        version: i64,
    ) -> impl Future<Output = Result<Option<SetChanges>, AdvisorySetUnavailable>> + Send;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetChanges {
    /// The set committed before it: 0 before the first.
    pub previous: i64,
    /// The first [`CHANGED_ADVISORIES_LISTED`] advisories it added or changed that no later set
    /// changed again, by feed and id.
    pub changed: Vec<ChangedAdvisory>,
    /// How many advisories it changed in all.
    pub changed_count: u64,
}

/// How many of the advisories a set changed are listed with it.
pub const CHANGED_ADVISORIES_LISTED: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangedAdvisory {
    pub feed: String,
    pub id: String,
}

#[derive(Debug, thiserror::Error)]
#[error("the advisory set is unavailable: {0}")]
pub struct AdvisorySetUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);
