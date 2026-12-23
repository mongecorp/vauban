use std::error::Error;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use time::OffsetDateTime;
use vauban_storage::contract::Digest;

use super::HourlyPulls;

/// How long after a cause is logged the next one is.
const BETWEEN_CAUSES: Duration = Duration::from_secs(60);

/// The pulls refused because policy could not be asked: each is counted, and the cause of one is
/// logged each minute.
#[derive(Default)]
pub struct UnavailablePulls {
    refused: AtomicU64,
    by_hour: Arc<HourlyPulls>,
    causes: Mutex<Causes>,
}

impl UnavailablePulls {
    /// Counts them by the hour in `by_hour` too, which holds them until they are written down.
    pub fn counting_hours_in(by_hour: Arc<HourlyPulls>) -> Self {
        Self {
            by_hour,
            ..Self::default()
        }
    }

    pub fn by_hour(&self) -> &HourlyPulls {
        &self.by_hour
    }

    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    pub(super) fn record(&self, repository: &str, digest: &Digest, cause: &dyn Error) {
        self.refused.fetch_add(1, Ordering::Relaxed);
        self.by_hour.record_at(OffsetDateTime::now_utc());
        let unlogged = self
            .causes
            .lock()
            .expect("no holder of the causes panics")
            .log_at(Instant::now());
        if let Some(unlogged) = unlogged {
            tracing::error!(
                repository, %digest, %cause, unlogged,
                "a pull was refused as policy cannot be asked"
            );
        }
    }
}

/// When a cause was last logged, and how many were not since.
#[derive(Default)]
struct Causes {
    logged_at: Option<Instant>,
    unlogged: u64,
}

impl Causes {
    /// Whether to log one at `now`: with how many were not since the last, or not at all.
    fn log_at(&mut self, now: Instant) -> Option<u64> {
        if self
            .logged_at
            .is_some_and(|logged_at| now < logged_at + BETWEEN_CAUSES)
        {
            self.unlogged += 1;
            return None;
        }
        self.logged_at = Some(now);
        Some(std::mem::take(&mut self.unlogged))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_cause_is_logged() {
        assert_eq!(Causes::default().log_at(Instant::now()), Some(0));
    }

    #[test]
    fn a_cause_within_the_minute_is_not_logged() {
        let (mut causes, first) = (Causes::default(), Instant::now());
        causes.log_at(first);

        assert_eq!(causes.log_at(first + Duration::from_secs(59)), None);
    }

    #[test]
    fn the_cause_logged_a_minute_later_says_how_many_were_not() {
        let (mut causes, first) = (Causes::default(), Instant::now());
        for seconds in [0, 1, 2] {
            causes.log_at(first + Duration::from_secs(seconds));
        }

        assert_eq!(causes.log_at(first + BETWEEN_CAUSES), Some(2));
    }
}
