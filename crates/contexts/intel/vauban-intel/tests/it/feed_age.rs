use time::OffsetDateTime;
use time::macros::datetime;
use vauban_intel::application::feed_age;
use vauban_intel::application::port::{AdvisorySets, AdvisorySetsError, FeedRefresh};
use vauban_intel::domain::Advisory;

const NOW: OffsetDateTime = datetime!(2026-12-05 12:00 UTC);

struct Refreshed(Option<OffsetDateTime>);

impl AdvisorySets for Refreshed {
    async fn current(&self) -> Result<i64, AdvisorySetsError> {
        Ok(0)
    }
    async fn open(&self) -> Result<i64, AdvisorySetsError> {
        Ok(1)
    }
    async fn record(&self, _: i64, _: &str, _: &[Advisory]) -> Result<(), AdvisorySetsError> {
        Ok(())
    }
    async fn commit(&self, _: i64) -> Result<i64, AdvisorySetsError> {
        Ok(0)
    }
    async fn sync_only(&self, _: &[String]) -> Result<(), AdvisorySetsError> {
        panic!("reading the feeds takes none off the list")
    }
    async fn refreshed(&self, _: &str, _: OffsetDateTime) -> Result<(), AdvisorySetsError> {
        Ok(())
    }
    async fn last_refreshed(&self, _: &str) -> Result<Option<OffsetDateTime>, AdvisorySetsError> {
        Ok(None)
    }
    async fn least_recent_refresh(&self) -> Result<Option<OffsetDateTime>, AdvisorySetsError> {
        Ok(self.0)
    }
    async fn refreshes(&self) -> Result<Vec<FeedRefresh>, AdvisorySetsError> {
        Ok(Vec::new())
    }
    async fn current_committed_at(&self) -> Result<Option<OffsetDateTime>, AdvisorySetsError> {
        Ok(None)
    }
}

#[tokio::test]
async fn the_feed_age_is_the_time_since_the_stalest_feed_was_refreshed() {
    let sample = feed_age(&Refreshed(Some(datetime!(2026-12-05 11:00 UTC))), NOW)
        .await
        .unwrap();
    assert_eq!(
        sample.map(|sample| (sample.name, sample.value)),
        Some(("vauban_feed_age_seconds", 3600.0))
    );
}

#[tokio::test]
async fn no_feed_age_is_reported_before_the_first_sync() {
    assert_eq!(feed_age(&Refreshed(None), NOW).await.unwrap(), None);
}
