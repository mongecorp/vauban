//! Where re-judging specs leave what could not be judged.

use std::sync::Mutex;

use vauban_policy::application::RejudgingError;
use vauban_policy::application::port::UnjudgedArtefacts;

/// Remembers each artefact left to be judged later.
#[derive(Default)]
pub struct JudgedLater(Mutex<Vec<String>>);

impl JudgedLater {
    pub fn artefacts(&self) -> Vec<String> {
        self.0.lock().expect("not poisoned").clone()
    }
}

impl UnjudgedArtefacts for JudgedLater {
    async fn judge_later(&self, artefacts: &[String]) -> Result<(), RejudgingError> {
        let mut later = self.0.lock().expect("not poisoned");
        later.extend_from_slice(artefacts);
        Ok(())
    }
}

/// Leaves nothing: the outbox is down.
pub struct NothingLeft;

impl UnjudgedArtefacts for NothingLeft {
    async fn judge_later(&self, _: &[String]) -> Result<(), RejudgingError> {
        Err(RejudgingError("down".into()))
    }
}
