//! What the read cache did over the last day, across every replica.

use time::{Duration, OffsetDateTime};

use super::CacheSignals;
use super::port::{CacheSignalActivity, CacheSignalsUnavailable};

/// How far back the read cache's signals are counted.
pub const SIGNALLED_OVER: Duration = Duration::hours(24);

/// What every replica's read cache did in the [`SIGNALLED_OVER`] before `now`.
pub async fn read_cache_signals(
    activity: &impl CacheSignalActivity,
    now: OffsetDateTime,
) -> Result<CacheSignals, CacheSignalsUnavailable> {
    activity.signals_since(now - SIGNALLED_OVER).await
}
