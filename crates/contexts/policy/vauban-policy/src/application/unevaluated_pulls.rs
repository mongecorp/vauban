//! The pulls this process served without a verdict, counted by the hour until written down.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Mutex;
use std::time::Duration;

use time::OffsetDateTime;
use uuid::Uuid;

use super::port::{UnevaluatedPullLog, UnevaluatedPullLogError};

const UNPOISONED: &str = "the hourly counts are never held across a panic";

/// How many pulls were served without a verdict in each hour, as this process counted them.
#[derive(Default)]
pub struct UnevaluatedPulls(Mutex<BTreeMap<OffsetDateTime, u64>>);

impl UnevaluatedPulls {
    pub fn record_at(&self, served_at: OffsetDateTime) {
        *self
            .0
            .lock()
            .expect(UNPOISONED)
            .entry(hour_of(served_at))
            .or_default() += 1;
    }

    /// Each hour still held, oldest first, with its count.
    pub fn held(&self) -> Vec<(OffsetDateTime, u64)> {
        let held = self.0.lock().expect(UNPOISONED);
        held.iter().map(|(hour, pulls)| (*hour, *pulls)).collect()
    }

    fn forget_before(&self, hour: OffsetDateTime) {
        self.0
            .lock()
            .expect(UNPOISONED)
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

/// Writes every hour held, then forgets those already over; on failure, holds them all.
pub async fn flush_unevaluated_pulls(
    pulls: &UnevaluatedPulls,
    log: &impl UnevaluatedPullLog,
    replica: Uuid,
    now: OffsetDateTime,
) -> Result<(), UnevaluatedPullLogError> {
    let held = pulls.held();
    if held.is_empty() {
        return Ok(());
    }
    log.keep(replica, &held).await?;
    pulls.forget_before(hour_of(now));
    Ok(())
}

/// Flushes every `period` until `stopping`, then once more.
pub async fn keep_flushing_unevaluated_pulls(
    pulls: &UnevaluatedPulls,
    log: &impl UnevaluatedPullLog,
    replica: Uuid,
    period: Duration,
    stopping: impl Future<Output = ()>,
) {
    tokio::pin!(stopping);
    let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    loop {
        tokio::select! {
            () = &mut stopping => break,
            _ = ticks.tick() => flush_logged(pulls, log, replica).await,
        }
    }
    flush_logged(pulls, log, replica).await;
}

async fn flush_logged(pulls: &UnevaluatedPulls, log: &impl UnevaluatedPullLog, replica: Uuid) {
    if let Err(error) =
        flush_unevaluated_pulls(pulls, log, replica, OffsetDateTime::now_utc()).await
    {
        tracing::warn!(%error, "the unevaluated pulls held could not be written; kept for the next flush");
    }
}
