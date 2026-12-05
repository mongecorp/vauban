use std::future::Future;

use time::OffsetDateTime;

use crate::domain::Advisory;

/// Where advisories are kept, one advisory set after another: each sync commits one (SAD §4.4.3).
pub trait AdvisorySets: Send + Sync {
    /// The last committed advisory set: 0 before the first.
    fn current(&self) -> impl Future<Output = Result<i64, AdvisorySetsError>> + Send;

    /// The set a sync writes into: the one an interrupted sync left open, or the next.
    fn open(&self) -> impl Future<Output = Result<i64, AdvisorySetsError>> + Send;

    /// Keeps the advisories `feed` modified since it last asserted them; how many changed.
    fn record(
        &self,
        set: i64,
        feed: &str,
        advisories: &[Advisory],
    ) -> impl Future<Output = Result<usize, AdvisorySetsError>> + Send;

    /// Commits `set` if it changed anything; the advisory set now current.
    fn commit(&self, set: i64) -> impl Future<Output = Result<i64, AdvisorySetsError>> + Send;

    fn refreshed(
        &self,
        feed: &str,
        at: OffsetDateTime,
    ) -> impl Future<Output = Result<(), AdvisorySetsError>> + Send;

    fn last_refreshed(
        &self,
        feed: &str,
    ) -> impl Future<Output = Result<Option<OffsetDateTime>, AdvisorySetsError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum AdvisorySetsError {
    #[error("the advisories are unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}
