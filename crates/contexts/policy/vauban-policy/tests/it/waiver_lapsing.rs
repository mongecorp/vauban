//! A waiver's expiry, once reached, takes out the waivers expired by then.

use std::sync::Mutex;

use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;
use vauban_outbox::Handler;
use vauban_policy::application::WaiverError;
use vauban_policy::application::port::LapseWaivers;
use vauban_policy::infrastructure::WaiverExpiryReachedHandler;

/// Lapses nothing, and says the waiver it is asked about is in force or not, as told.
#[derive(Default)]
struct Lapsing {
    is_in_force: bool,
    lapsed: Mutex<Vec<(Uuid, OffsetDateTime)>>,
}

impl LapseWaivers for &Lapsing {
    async fn lapse(&self, reached: Uuid, now: OffsetDateTime) -> Result<bool, WaiverError> {
        self.lapsed
            .lock()
            .expect("no test panics holding it")
            .push((reached, now));
        Ok(!self.is_in_force)
    }
}

#[tokio::test]
async fn a_waiver_whose_expiry_is_reached_is_lapsed_with_every_waiver_expired_by_then() {
    let (lapsing, reached) = (Lapsing::default(), Uuid::now_v7());
    let before = OffsetDateTime::now_utc();
    WaiverExpiryReachedHandler::new(&lapsing)
        .handle(&json!({ "waiver": reached }))
        .await
        .expect("the event is handled");
    let lapsed = lapsing
        .lapsed
        .lock()
        .expect("no test panics holding it")
        .clone();
    assert!(matches!(lapsed[..], [(waiver, now)] if waiver == reached && now >= before));
}

#[tokio::test]
async fn keeps_the_expiry_of_a_waiver_still_in_force_by_this_clock_to_try_again() {
    let lapsing = Lapsing {
        is_in_force: true,
        ..Lapsing::default()
    };
    let handled = WaiverExpiryReachedHandler::new(&lapsing)
        .handle(&json!({ "waiver": Uuid::now_v7() }))
        .await;
    assert!(handled.is_err());
}

#[tokio::test]
async fn refuses_an_event_that_names_no_waiver() {
    let lapsing = Lapsing::default();
    let handled = WaiverExpiryReachedHandler::new(&lapsing)
        .handle(&json!({}))
        .await;
    assert!(handled.is_err());
}
