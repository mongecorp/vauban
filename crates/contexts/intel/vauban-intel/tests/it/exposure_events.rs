//! The outbox events after which what an artefact counts toward is refreshed.

use std::sync::Mutex;

use vauban_intel::application::port::{ExposureError, RefreshExposure};
use vauban_intel::infrastructure::exposure_events::{
    FindingsChangedExposureHandler, HoldingsChangedHandler,
};
use vauban_outbox::Handler;

#[derive(Default)]
struct Refreshed(Mutex<Vec<String>>);

impl RefreshExposure for Refreshed {
    async fn refresh_exposure(&self, digest: &str) -> Result<(), ExposureError> {
        self.0.lock().unwrap().push(digest.to_owned());
        Ok(())
    }
}

#[tokio::test]
async fn refreshes_the_artefact_whose_holdings_changed() {
    let refreshed = Refreshed::default();
    let event = serde_json::json!({ "digest": "sha256:aaaa" });
    HoldingsChangedHandler::new(&refreshed)
        .handle(&event)
        .await
        .unwrap();
    assert_eq!(*refreshed.0.lock().unwrap(), ["sha256:aaaa"]);
}

#[tokio::test]
async fn refreshes_each_artefact_whose_findings_changed() {
    let refreshed = Refreshed::default();
    let event = serde_json::json!({ "artefacts": ["sha256:aaaa", "sha256:bbbb"] });
    FindingsChangedExposureHandler::new(&refreshed)
        .handle(&event)
        .await
        .unwrap();
    assert_eq!(*refreshed.0.lock().unwrap(), ["sha256:aaaa", "sha256:bbbb"]);
}

#[tokio::test]
async fn refuses_a_payload_that_is_not_a_holdings_change() {
    let refreshed = Refreshed::default();
    let handler = HoldingsChangedHandler::new(&refreshed);
    assert!(
        handler
            .handle(&serde_json::json!({ "digest": 3 }))
            .await
            .is_err()
    );
}
