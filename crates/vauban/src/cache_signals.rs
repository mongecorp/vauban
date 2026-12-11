//! What every replica's read cache did over the last day, as storage keeps it, for the API.

use time::{Duration, OffsetDateTime};
use vauban_api::{
    CacheSignalsOfTheDay, CacheSignalsUnavailable, CacheSignalsView, SIGNALLED_OVER_HOURS,
};
use vauban_storage::application::port::CacheSignalActivity;

/// The read cache's signals over the last [`SIGNALLED_OVER_HOURS`], summed from `activity`.
pub struct DaysCacheSignals<C>(pub C);

impl<C: CacheSignalActivity> CacheSignalsOfTheDay for DaysCacheSignals<C> {
    async fn signals(&self) -> Result<CacheSignalsView, CacheSignalsUnavailable> {
        let since = OffsetDateTime::now_utc() - Duration::hours(i64::from(SIGNALLED_OVER_HOURS));
        let signals = self
            .0
            .signals_since(since)
            .await
            .map_err(|error| CacheSignalsUnavailable(Box::new(error)))?;
        Ok(CacheSignalsView {
            hours: SIGNALLED_OVER_HOURS,
            hits: signals.hits,
            evictions: signals.evictions,
            bypasses: signals.bypasses,
        })
    }
}
