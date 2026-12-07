use super::Denial;

/// The repository whose policy judges the artefact, and the version of every input the verdict is
/// computed from: a changed input makes the old verdict unreachable rather than stale (VADR-003,
/// D-25).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VerdictKey {
    pub repository: String,
    pub artefact_digest: String,
    pub artefact_facts_version: i64,
    pub policy_version: i64,
    pub advisory_set_version: i64,
    pub waiver_set_version: i64,
}

/// The only answer to "may this pass?": a refusal says why, and unevaluable is neither.
///
/// ```compile_fail,E0063
/// # use vauban_policy::domain::{Verdict, VerdictKey};
/// fn refuse(key: VerdictKey) -> Verdict {
///     Verdict::NonCompliant { key }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Compliant {
        key: VerdictKey,
    },
    NonCompliant {
        key: VerdictKey,
        denial: Box<Denial>,
    },
    Unevaluable {
        key: VerdictKey,
        reason: UnevaluableReason,
    },
}

impl Verdict {
    pub fn key(&self) -> &VerdictKey {
        match self {
            Verdict::Compliant { key }
            | Verdict::NonCompliant { key, .. }
            | Verdict::Unevaluable { key, .. } => key,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnevaluableReason {
    CompositionUnknown,
    CompositionPartial,
    ProvenanceUnverifiable,
    PolicyInputsUnavailable,
}
