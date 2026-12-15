//! A waiver's expiry, once reached, takes out the waivers expired by then.

use std::sync::Mutex;

use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;
use vauban_outbox::Handler;
use vauban_policy::application::WaiverError;
use vauban_policy::application::port::LapseWaivers;
use vauban_policy::domain::Waiver;
use vauban_policy::infrastructure::WaiverExpiryReachedHandler;

#[derive(Default)]
struct Lapsing {
    lapsed_at: Mutex<Vec<OffsetDateTime>>,
}

impl LapseWaivers for &Lapsing {
    async fn lapse(&self, now: OffsetDateTime) -> Result<Vec<Waiver>, WaiverError> {
        self.lapsed_at
            .lock()
            .expect("no test panics holding it")
            .push(now);
        Ok(Vec::new())
    }
}

#[tokio::test]
async fn a_waiver_whose_expiry_is_reached_is_lapsed_with_every_waiver_expired_by_then() {
    let lapsing = Lapsing::default();
    let before = OffsetDateTime::now_utc();
    WaiverExpiryReachedHandler::new(&lapsing)
        .handle(&json!({ "waiver": Uuid::now_v7() }))
        .await
        .expect("the event is handled");
    let lapsed_at = lapsing
        .lapsed_at
        .lock()
        .expect("no test panics holding it")
        .clone();
    assert!(matches!(lapsed_at[..], [now] if now >= before));
}

#[tokio::test]
async fn refuses_an_event_that_names_no_waiver() {
    let lapsing = Lapsing::default();
    let handled = WaiverExpiryReachedHandler::new(&lapsing)
        .handle(&json!({}))
        .await;
    assert!(handled.is_err());
}
