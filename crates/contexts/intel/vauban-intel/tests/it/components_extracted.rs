use std::sync::Mutex;

use vauban_intel::application::port::{MatchArtefact, MatchingError};
use vauban_intel::infrastructure::components_extracted::ComponentsExtractedHandler;
use vauban_outbox::Handler;

#[derive(Default)]
struct Matched(Mutex<Vec<String>>);

impl MatchArtefact for Matched {
    async fn match_artefact(&self, digest: &str, _facts_version: i64) -> Result<(), MatchingError> {
        self.0.lock().unwrap().push(digest.to_owned());
        Ok(())
    }
}

#[tokio::test]
async fn matches_the_artefact_whose_components_were_extracted() {
    let matched = Matched::default();
    let event = serde_json::json!({ "repository": "team/app", "digest": "sha256:aaaa", "facts_version": 3 });
    ComponentsExtractedHandler::new(&matched)
        .handle(&event)
        .await
        .unwrap();
    assert_eq!(*matched.0.lock().unwrap(), vec!["sha256:aaaa".to_owned()]);
}

#[tokio::test]
async fn refuses_a_payload_that_is_not_the_event() {
    let matched = Matched::default();
    let handler = ComponentsExtractedHandler::new(&matched);
    assert!(
        handler
            .handle(&serde_json::json!({ "digest": 3 }))
            .await
            .is_err()
    );
}
