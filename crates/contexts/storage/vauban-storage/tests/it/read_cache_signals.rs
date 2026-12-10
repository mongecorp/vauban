//! What the read cache did — hits, evictions, bypasses — counted by the hour and written down so
//! the settings can read a day of it across every replica.

use std::sync::Mutex;

use time::OffsetDateTime;
use time::macros::datetime;
use uuid::Uuid;
use vauban_storage::application::port::{CacheSignalLog, CacheSignalLogError};
use vauban_storage::application::{CacheSignals, HourlyCacheSignals, flush_cache_signals};

const REPLICA: Uuid = Uuid::from_u128(7);

fn signals(hits: u64, evictions: u64, bypasses: u64) -> CacheSignals {
    CacheSignals {
        hits,
        evictions,
        bypasses,
    }
}

/// Keeps what it is handed, as the table does: an hour written again holds the latest count.
#[derive(Default)]
struct Kept {
    rows: Mutex<Vec<(Uuid, OffsetDateTime, CacheSignals)>>,
    is_failing: bool,
}

impl Kept {
    fn failing() -> Self {
        Self {
            is_failing: true,
            ..Self::default()
        }
    }

    fn rows(&self) -> Vec<(Uuid, OffsetDateTime, CacheSignals)> {
        self.rows.lock().unwrap().clone()
    }
}

impl CacheSignalLog for Kept {
    async fn keep(
        &self,
        replica: Uuid,
        hours: &[(OffsetDateTime, CacheSignals)],
    ) -> Result<(), CacheSignalLogError> {
        if self.is_failing {
            return Err(CacheSignalLogError("the database is away".into()));
        }
        let mut rows = self.rows.lock().unwrap();
        for (hour, counted) in hours {
            rows.retain(|(kept, at, _)| !(*kept == replica && at == hour));
            rows.push((replica, *hour, *counted));
        }
        rows.sort_by_key(|(replica, hour, _)| (*replica, *hour));
        Ok(())
    }

    async fn forget_before(&self, _: OffsetDateTime) -> Result<(), CacheSignalLogError> {
        Ok(())
    }
}

#[test]
fn counts_what_the_cache_did_since_last_observed_in_the_hour_it_is_observed() {
    let hourly = HourlyCacheSignals::default();

    hourly.observe_at(signals(3, 1, 0), datetime!(2026-12-10 09:05 UTC));
    hourly.observe_at(signals(5, 1, 2), datetime!(2026-12-10 09:59 UTC));
    hourly.observe_at(signals(9, 4, 2), datetime!(2026-12-10 10:00 UTC));

    assert_eq!(
        hourly.held(),
        vec![
            (datetime!(2026-12-10 09:00 UTC), signals(5, 1, 2)),
            (datetime!(2026-12-10 10:00 UTC), signals(4, 3, 0)),
        ]
    );
}

#[test]
fn holds_no_hour_in_which_the_cache_did_nothing() {
    let hourly = HourlyCacheSignals::default();

    hourly.observe_at(signals(2, 0, 0), datetime!(2026-12-10 09:05 UTC));
    hourly.observe_at(signals(2, 0, 0), datetime!(2026-12-10 10:05 UTC));

    assert_eq!(
        hourly.held(),
        vec![(datetime!(2026-12-10 09:00 UTC), signals(2, 0, 0))]
    );
}

#[tokio::test]
async fn writes_each_hour_s_signals_and_forgets_the_hours_already_over() {
    let (hourly, kept) = (HourlyCacheSignals::default(), Kept::default());
    hourly.observe_at(signals(1, 0, 0), datetime!(2026-12-10 09:05 UTC));

    flush_cache_signals(
        &hourly,
        signals(3, 1, 0),
        &kept,
        REPLICA,
        datetime!(2026-12-10 10:02 UTC),
    )
    .await
    .expect("the signals are written");

    assert_eq!(
        (kept.rows(), hourly.held()),
        (
            vec![
                (REPLICA, datetime!(2026-12-10 09:00 UTC), signals(1, 0, 0)),
                (REPLICA, datetime!(2026-12-10 10:00 UTC), signals(2, 1, 0)),
            ],
            vec![(datetime!(2026-12-10 10:00 UTC), signals(2, 1, 0))]
        )
    );
}

#[tokio::test]
async fn writing_the_same_hour_again_counts_its_signals_once() {
    let (hourly, kept) = (HourlyCacheSignals::default(), Kept::default());
    let now = datetime!(2026-12-10 10:02 UTC);

    for totals in [signals(1, 0, 0), signals(3, 1, 1), signals(3, 1, 1)] {
        flush_cache_signals(&hourly, totals, &kept, REPLICA, now)
            .await
            .expect("the signals are written");
    }

    assert_eq!(
        kept.rows(),
        vec![(REPLICA, datetime!(2026-12-10 10:00 UTC), signals(3, 1, 1))]
    );
}

#[tokio::test]
async fn holds_every_count_it_could_not_write_for_the_next_flush() {
    let hourly = HourlyCacheSignals::default();
    hourly.observe_at(signals(1, 0, 0), datetime!(2026-12-10 09:05 UTC));

    let flushed = flush_cache_signals(
        &hourly,
        signals(1, 0, 0),
        &Kept::failing(),
        REPLICA,
        datetime!(2026-12-10 10:02 UTC),
    )
    .await;

    assert_eq!(
        (flushed.is_err(), hourly.held()),
        (
            true,
            vec![(datetime!(2026-12-10 09:00 UTC), signals(1, 0, 0))]
        )
    );
}
