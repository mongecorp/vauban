//! The pulls this process answered in one same way, counted by the hour and written down so the
//! overview can read a day of them across every replica.

use std::sync::Mutex;

use time::OffsetDateTime;
use time::macros::datetime;
use uuid::Uuid;
use vauban_policy::application::port::{HourlyPullLog, HourlyPullLogError};
use vauban_policy::application::{HourlyPulls, flush_hourly_pulls};

const REPLICA: Uuid = Uuid::from_u128(7);

/// Keeps what it is handed, as the table does: an hour written again holds the latest count.
#[derive(Default)]
struct Kept {
    rows: Mutex<Vec<(Uuid, OffsetDateTime, u64)>>,
    is_failing: bool,
}

impl Kept {
    fn failing() -> Self {
        Self {
            is_failing: true,
            ..Self::default()
        }
    }

    fn rows(&self) -> Vec<(Uuid, OffsetDateTime, u64)> {
        self.rows.lock().unwrap().clone()
    }
}

impl HourlyPullLog for Kept {
    async fn keep(
        &self,
        replica: Uuid,
        hours: &[(OffsetDateTime, u64)],
    ) -> Result<(), HourlyPullLogError> {
        if self.is_failing {
            return Err(HourlyPullLogError("the database is away".into()));
        }
        let mut rows = self.rows.lock().unwrap();
        for (hour, pulls) in hours {
            rows.retain(|(kept, at, _)| !(*kept == replica && at == hour));
            rows.push((replica, *hour, *pulls));
        }
        rows.sort();
        Ok(())
    }

    async fn forget_before(&self, _: OffsetDateTime) -> Result<(), HourlyPullLogError> {
        Ok(())
    }
}

#[test]
fn counts_each_pull_in_the_hour_it_was_answered() {
    let pulls = HourlyPulls::default();

    pulls.record_at(datetime!(2026-12-10 09:05 UTC));
    pulls.record_at(datetime!(2026-12-10 09:59 UTC));
    pulls.record_at(datetime!(2026-12-10 10:00 UTC));

    assert_eq!(
        pulls.held(),
        vec![
            (datetime!(2026-12-10 09:00 UTC), 2),
            (datetime!(2026-12-10 10:00 UTC), 1),
        ]
    );
}

#[tokio::test]
async fn writes_each_hour_s_count_and_forgets_the_hours_already_over() {
    let (pulls, kept) = (HourlyPulls::default(), Kept::default());
    pulls.record_at(datetime!(2026-12-10 09:05 UTC));
    pulls.record_at(datetime!(2026-12-10 10:01 UTC));

    flush_hourly_pulls(&pulls, &kept, REPLICA, datetime!(2026-12-10 10:02 UTC))
        .await
        .expect("the counts are written");

    assert_eq!(
        (kept.rows(), pulls.held()),
        (
            vec![
                (REPLICA, datetime!(2026-12-10 09:00 UTC), 1),
                (REPLICA, datetime!(2026-12-10 10:00 UTC), 1),
            ],
            vec![(datetime!(2026-12-10 10:00 UTC), 1)]
        )
    );
}

#[tokio::test]
async fn writing_the_same_hour_again_counts_its_pulls_once() {
    let (pulls, kept) = (HourlyPulls::default(), Kept::default());
    pulls.record_at(datetime!(2026-12-10 10:01 UTC));
    let now = datetime!(2026-12-10 10:02 UTC);
    flush_hourly_pulls(&pulls, &kept, REPLICA, now)
        .await
        .expect("the counts are written");

    pulls.record_at(datetime!(2026-12-10 10:03 UTC));
    flush_hourly_pulls(&pulls, &kept, REPLICA, now)
        .await
        .expect("the counts are written");
    flush_hourly_pulls(&pulls, &kept, REPLICA, now)
        .await
        .expect("the counts are written");

    assert_eq!(
        kept.rows(),
        vec![(REPLICA, datetime!(2026-12-10 10:00 UTC), 2)]
    );
}

#[tokio::test]
async fn holds_every_count_it_could_not_write_for_the_next_flush() {
    let pulls = HourlyPulls::default();
    pulls.record_at(datetime!(2026-12-10 09:05 UTC));

    let flushed = flush_hourly_pulls(
        &pulls,
        &Kept::failing(),
        REPLICA,
        datetime!(2026-12-10 10:02 UTC),
    )
    .await;

    assert_eq!(
        (flushed.is_err(), pulls.held()),
        (true, vec![(datetime!(2026-12-10 09:00 UTC), 1)])
    );
}
