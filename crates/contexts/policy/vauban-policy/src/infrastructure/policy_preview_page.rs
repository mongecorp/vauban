//! The outbox handler for policy's own `policy_preview.page`, behind the preview's in-port.

use serde::Deserialize;
use serde_json::Value;
use time::OffsetDateTime;
use vauban_outbox::{Failure, Handler, Handling};
use vauban_policy_contract::PolicyPreviewPage;

use crate::application::port::JudgePreviewPage;

pub struct PolicyPreviewPageHandler<J> {
    pages: J,
}

impl<J> PolicyPreviewPageHandler<J> {
    pub fn new(pages: J) -> Self {
        Self { pages }
    }
}

impl<J: JudgePreviewPage> Handler for PolicyPreviewPageHandler<J> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let page = PolicyPreviewPage::deserialize(payload).map_err(|error| {
                Failure::new(format!("not a policy_preview.page event: {error}"))
            })?;
            self.pages
                .judge(&page, OffsetDateTime::now_utc())
                .await
                .map_err(|failure| Failure::new(failure.to_string()))
        })
    }
}
