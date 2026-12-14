//! The outbox handler for the registry's `repository.enforcement_enabled`, behind the in-port that
//! judges what the repository already holds.

use serde::Deserialize;
use serde_json::Value;
use time::OffsetDateTime;
use vauban_outbox::{Failure, Handler, Handling};
use vauban_policy_contract::EnforcedRepositoryJudging;
use vauban_registry::contract::EnforcementEnabled;

use crate::application::port::JudgeEnforcedRepository;

pub struct EnforcementEnabledHandler<J> {
    judging: J,
}

impl<J> EnforcementEnabledHandler<J> {
    pub fn new(judging: J) -> Self {
        Self { judging }
    }
}

impl<J: JudgeEnforcedRepository> Handler for EnforcementEnabledHandler<J> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let enabled = EnforcementEnabled::deserialize(payload).map_err(|error| {
                Failure::new(format!(
                    "not a repository.enforcement_enabled event: {error}"
                ))
            })?;
            let first_page = EnforcedRepositoryJudging {
                repository: enabled.repository,
                after: None,
            };
            judge_page(&self.judging, &first_page).await
        })
    }
}

/// Judges one page of what the repository holds, and says so.
pub(super) async fn judge_page(
    judging: &impl JudgeEnforcedRepository,
    page: &EnforcedRepositoryJudging,
) -> Result<(), Failure> {
    let judged = judging
        .judge_enforced(page, OffsetDateTime::now_utc())
        .await
        .map_err(|failure| Failure::new(failure.to_string()))?;
    tracing::info!(
        repository = page.repository,
        judged = judged.judged,
        unjudged = judged.unjudged,
        "what a repository enforcing policy holds judged"
    );
    Ok(())
}
