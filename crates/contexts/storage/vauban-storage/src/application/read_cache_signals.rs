//! What the read cache did, counted by the hour from its running totals until written down.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Mutex;
use std::time::Duration;

use time::OffsetDateTime;
use uuid::Uuid;

use super::port::{CacheSignalLog, CacheSignalLogError};

const UNPOISONED: &str = "the hourly signals are never held across a panic";

/// Reads the read cache served, entries it evicted, and reads it served around an error.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheSignals {
    pub hits: u64,
    pub evictions: u64,
    pub bypasses: u64,
}

impl CacheSignals {
    fn since(self, earlier: Self) -> Self {
        Self {
            hits: self.hits.saturating_sub(earlier.hits),
            evictions: self.evictions.saturating_sub(earlier.evictions),
            bypasses: self.bypasses.saturating_sub(earlier.bypasses),
        }
    }

    fn add(&mut self, more: Self) {
        self.hits += more.hits;
        self.evictions += more.evictions;
        self.bypasses += more.bypasses;
    }
}

#[derive(Default)]
struct Held {
    last_observed: CacheSignals,
    by_hour: BTreeMap<OffsetDateTime, CacheSignals>,
}

/// What the read cache did in each hour, as this process observed its totals.
#[derive(Default)]
pub struct HourlyCacheSignals(Mutex<Held>);

impl HourlyCacheSignals {
    /// Counts what the cache did since last observed in the hour of `at`.
    pub fn observe_at(&self, totals: CacheSignals, at: OffsetDateTime) {
        let mut held = self.0.lock().expect(UNPOISONED);
        let done = totals.since(held.last_observed);
        held.last_observed = totals;
        if done != CacheSignals::default() {
            held.by_hour.entry(hour_of(at)).or_default().add(done);
        }
    }

    /// Each hour still held, oldest first, with its signals.
    pub fn held(&self) -> Vec<(OffsetDateTime, CacheSignals)> {
        let held = self.0.lock().expect(UNPOISONED);
        held.by_hour
            .iter()
            .map(|(hour, signals)| (*hour, *signals))
            .collect()
    }

    fn forget_before(&self, hour: OffsetDateTime) {
        self.0
            .lock()
            .expect(UNPOISONED)
            .by_hour
            .retain(|held, _| *held >= hour);
    }
}

fn hour_of(moment: OffsetDateTime) -> OffsetDateTime {
    moment
        .replace_minute(0)
        .and_then(|moment| moment.replace_second(0))
        .and_then(|moment| moment.replace_nanosecond(0))
        .expect("zero is a valid minute, second and nanosecond")
}

/// Observes `totals`, writes every hour held, then forgets those already over; on failure, holds
/// them all.
pub async fn flush_cache_signals(
    hourly: &HourlyCacheSignals,
    totals: CacheSignals,
    log: &impl CacheSignalLog,
    replica: Uuid,
    now: OffsetDateTime,
) -> Result<(), CacheSignalLogError> {
    hourly.observe_at(totals, now);
    let held = hourly.held();
    if held.is_empty() {
        return Ok(());
    }
    log.keep(replica, &held).await?;
    hourly.forget_before(hour_of(now));
    Ok(())
}

/// Flushes the totals `observed` every `period` until `stopping`, then once more.
pub async fn keep_flushing_cache_signals(
    hourly: &HourlyCacheSignals,
    observed: impl Fn() -> CacheSignals,
    log: &impl CacheSignalLog,
    replica: Uuid,
    period: Duration,
    stopping: impl Future<Output = ()>,
) {
    tokio::pin!(stopping);
    let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    loop {
        tokio::select! {
            () = &mut stopping => break,
            _ = ticks.tick() => flush_logged(hourly, observed(), log, replica).await,
        }
    }
    flush_logged(hourly, observed(), log, replica).await;
}

async fn flush_logged(
    hourly: &HourlyCacheSignals,
    totals: CacheSignals,
    log: &impl CacheSignalLog,
    replica: Uuid,
) {
    if let Err(error) =
        flush_cache_signals(hourly, totals, log, replica, OffsetDateTime::now_utc()).await
    {
        tracing::warn!(%error, "the read cache's signals could not be written; kept for the next flush");
    }
}
