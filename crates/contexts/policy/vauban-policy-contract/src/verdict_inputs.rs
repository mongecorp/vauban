use serde::{Deserialize, Serialize};

/// The outbox topic of [`VerdictInputsChanged`].
pub const VERDICT_INPUTS_CHANGED: &str = "verdict_inputs.changed";

/// A policy or waiver change left every kept verdict behind: what repositories that enforce
/// policy hold is judged again, a page at a time, after `after`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictInputsChanged {
    pub input: ChangedInput,
    pub version: i64,
    #[serde(default)]
    pub after: Option<JudgedUpTo>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangedInput {
    Policy,
    WaiverSet,
}

/// The last holding a page judged, in order of repository and digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JudgedUpTo {
    pub repository: String,
    pub digest: String,
}
