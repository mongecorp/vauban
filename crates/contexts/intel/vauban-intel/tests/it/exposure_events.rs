//! The outbox events after which what an artefact counts toward is refreshed.

use std::sync::Mutex;

use vauban_intel::application::port::{ExposureError, RefreshExposure, RefreshExposurePages};
use vauban_intel::contract::{ExposureRebuildRequested, RepositoryExposurePage};
use vauban_intel::infrastructure::exposure_events::{
    ExposureRebuildRequestedHandler, FindingsChangedExposureHandler, HoldingsChangedHandler,
    RepositoryExposurePageHandler, RepositoryHoldingsChangedHandler,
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

#[derive(Default)]
struct Paged {
    repositories: Mutex<Vec<RepositoryExposurePage>>,
    rebuilds: Mutex<Vec<ExposureRebuildRequested>>,
}

impl RefreshExposurePages for Paged {
    async fn refresh_repository(&self, page: &RepositoryExposurePage) -> Result<(), ExposureError> {
        self.repositories.lock().unwrap().push(page.clone());
        Ok(())
    }

    async fn rebuild(&self, page: &ExposureRebuildRequested) -> Result<(), ExposureError> {
        self.rebuilds.lock().unwrap().push(page.clone());
        Ok(())
    }
}

#[tokio::test]
async fn refreshes_the_first_page_of_a_repository_whose_release_rule_changed() {
    let paged = Paged::default();
    let event = serde_json::json!({ "repository": "team/releases" });
    RepositoryHoldingsChangedHandler::new(&paged)
        .handle(&event)
        .await
        .unwrap();
    assert_eq!(
        *paged.repositories.lock().unwrap(),
        [RepositoryExposurePage {
            repository: "team/releases".to_owned(),
            after: None,
        }]
    );
}

#[tokio::test]
async fn refreshes_the_next_page_of_a_repository_asked_for() {
    let paged = Paged::default();
    let event = serde_json::json!({ "repository": "team/releases", "after": "sha256:aaaa" });
    RepositoryExposurePageHandler::new(&paged)
        .handle(&event)
        .await
        .unwrap();
    assert_eq!(
        *paged.repositories.lock().unwrap(),
        [RepositoryExposurePage {
            repository: "team/releases".to_owned(),
            after: Some("sha256:aaaa".to_owned()),
        }]
    );
}

#[tokio::test]
async fn rebuilds_the_page_of_held_artefacts_asked_for() {
    let paged = Paged::default();
    let event = serde_json::json!({ "after": null });
    ExposureRebuildRequestedHandler::new(&paged)
        .handle(&event)
        .await
        .unwrap();
    assert_eq!(
        *paged.rebuilds.lock().unwrap(),
        [ExposureRebuildRequested { after: None }]
    );
}
