use serde::{Deserialize, Serialize};

use crate::JudgedUpTo;

/// The outbox topic of [`EnforcedRepositoryJudging`].
pub const ENFORCED_REPOSITORY_JUDGING: &str = "enforced_repository.judging";

/// A repository began enforcing policy: what it holds is judged, a page at a time, after `after`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnforcedRepositoryJudging {
    pub repository: String,
    #[serde(default)]
    pub after: Option<JudgedUpTo>,
}
