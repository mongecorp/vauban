//! A repository declared itself has the waivers in force read again under its own authority.

use std::sync::atomic::{AtomicI64, Ordering};

use serde_json::json;
use vauban_outbox::Handler;
use vauban_policy::application::port::{WaiverSet, WaiversError};
use vauban_policy::infrastructure::RepositoryDeclaredItselfHandler;

/// Counts how many times it is renewed.
#[derive(Default)]
struct Renewed(AtomicI64);

impl WaiverSet for &Renewed {
    async fn renew(&self) -> Result<i64, WaiversError> {
        Ok(self.0.fetch_add(1, Ordering::Relaxed) + 1)
    }
}

#[tokio::test]
async fn a_repository_declared_itself_renews_the_waiver_set() {
    let waivers = Renewed::default();

    RepositoryDeclaredItselfHandler::new(&waivers)
        .handle(&json!({ "repository": "dockerhub/library/alpine" }))
        .await
        .expect("the event is handled");

    assert_eq!(waivers.0.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn refuses_an_event_that_names_no_repository() {
    let waivers = Renewed::default();

    let handled = RepositoryDeclaredItselfHandler::new(&waivers)
        .handle(&json!({}))
        .await;

    assert!(handled.is_err());
}
