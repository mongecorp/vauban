//! The outbox handler for provenance's `repository_trust.changed`, behind the in-port that judges
//! what a repository enforcing policy holds.

use serde::Deserialize;
use serde_json::Value;
use vauban_outbox::{Failure, Handler, Handling};
use vauban_policy_contract::EnforcedRepositoryJudging;
use vauban_provenance::contract::RepositoryTrustChanged;

use super::enforcement_enabled::judge_page;
use crate::application::port::JudgeEnforcedRepository;

pub struct RepositoryTrustChangedHandler<J> {
    judging: J,
}

impl<J> RepositoryTrustChangedHandler<J> {
    pub fn new(judging: J) -> Self {
        Self { judging }
    }
}

impl<J: JudgeEnforcedRepository> Handler for RepositoryTrustChangedHandler<J> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let changed = RepositoryTrustChanged::deserialize(payload).map_err(|error| {
                Failure::new(format!("not a repository_trust.changed event: {error}"))
            })?;
            let first_page = EnforcedRepositoryJudging {
                repository: changed.repository,
                after: None,
            };
            judge_page(&self.judging, &first_page).await
        })
    }
}
