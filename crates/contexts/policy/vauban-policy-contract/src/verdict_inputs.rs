use serde::{Deserialize, Serialize};

/// The outbox topic of [`VerdictInputsChanged`].
pub const VERDICT_INPUTS_CHANGED: &str = "verdict_inputs.changed";

/// The outbox topic of a [`VerdictInputsChanged`] an upgrade asks of the release it installs: only
/// that release subscribes, so a previous release still running takes none of its pages.
pub const JUDGING_UPGRADED: &str = "judging.upgraded";

/// The same, asked by the upgrade that brings the rule on unknown components.
pub const COMPONENTS_KNOWN_JUDGING: &str = "judging.components_known";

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
