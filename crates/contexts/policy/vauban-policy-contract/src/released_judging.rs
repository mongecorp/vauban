use serde::{Deserialize, Serialize};

use crate::JudgedUpTo;

/// The outbox topic of [`ReleasedJudging`].
pub const RELEASED_JUDGING: &str = "released.judging";

/// The findings were rebuilt: every released artefact is judged again, a page at a time, after
/// `after`, in the walk numbered `walk`; a newer rebuild's walk stops it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleasedJudging {
    pub walk: i64,
    #[serde(default)]
    pub after: Option<JudgedUpTo>,
}
