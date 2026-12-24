use sha2::{Digest as _, Sha256};

use super::Denial;

/// The repository whose policy judges the artefact, and the version of every input the verdict is
/// computed from: a changed input makes the old verdict unreachable rather than stale. The advisory
/// set is what it was judged under, not part of what finds it: its findings revision is.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VerdictKey {
    pub repository: String,
    pub artefact_digest: String,
    pub artefact_facts_version: i64,
    /// The artefact's findings revision, moved by every matching that changes its findings.
    pub matched_facts_version: i64,
    /// Moved by everything kept of the artefact's provenance.
    pub provenance_revision: i64,
    /// What was judged of the indexes listing the artefact, as [`signing_indexes`] says it.
    pub signing_indexes: String,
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

/// What a policy decides of an artefact, before a key says under which versions: a decision
/// alone is never cached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Compliant,
    NonCompliant(Box<Denial>),
    Unevaluable(UnevaluableReason),
}

impl Decision {
    /// The verdict this decision is under `key`.
    pub fn under(self, key: VerdictKey) -> Verdict {
        match self {
            Decision::Compliant => Verdict::Compliant { key },
            Decision::NonCompliant(denial) => Verdict::NonCompliant { key, denial },
            Decision::Unevaluable(reason) => Verdict::Unevaluable { key, reason },
        }
    }
}

impl Verdict {
    pub fn decision(self) -> Decision {
        match self {
            Verdict::Compliant { .. } => Decision::Compliant,
            Verdict::NonCompliant { denial, .. } => Decision::NonCompliant(denial),
            Verdict::Unevaluable { reason, .. } => Decision::Unevaluable(reason),
        }
    }

    pub fn key(&self) -> &VerdictKey {
        match self {
            Verdict::Compliant { key }
            | Verdict::NonCompliant { key, .. }
            | Verdict::Unevaluable { key, .. } => key,
        }
    }

    /// Whether it says only how far the artefact's evaluation is, which may change under its key.
    pub fn is_provisional(&self) -> bool {
        matches!(self, Verdict::Unevaluable { reason, .. } if reason.is_provisional())
    }

    pub fn is_awaiting_attachments(&self) -> bool {
        matches!(
            self,
            Verdict::Unevaluable {
                reason: UnevaluableReason::AttachmentsNotRead,
                ..
            }
        )
    }

    /// Whether the artefact is still being evaluated, so that waiting may bring a decision.
    pub fn is_awaiting_evaluation(&self) -> bool {
        matches!(
            self,
            Verdict::Unevaluable {
                reason: UnevaluableReason::CompositionNotRecorded
                    | UnevaluableReason::FindingsNotMatched
                    | UnevaluableReason::AttachmentsNotRead,
                ..
            }
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnevaluableReason {
    CompositionUnknown,
    CompositionNotRecorded,
    FindingsNotMatched,
    /// A signature or an attestation held with it is still to be read.
    AttachmentsNotRead,
    CompositionGivenUp,
    MatchingGivenUp,
    CompositionPartial,
    ProvenanceUnverifiable,
    PolicyInputsUnavailable,
}

impl UnevaluableReason {
    /// Whether the artefact's evaluation has not ended, or was given up on.
    pub fn is_provisional(&self) -> bool {
        matches!(
            self,
            Self::CompositionNotRecorded
                | Self::FindingsNotMatched
                | Self::AttachmentsNotRead
                | Self::CompositionGivenUp
                | Self::MatchingGivenUp
        )
    }
}

/// What of the indexes listing an artefact counts for it: a verdict kept when less did is not found.
const COUNTED_OF_AN_INDEX: &str = "signatures and provenances";

/// The indexes listing an artefact, each by its digest and provenance revision, said in a fixed
/// size: the SHA-256 of what counts of them, then their sorted lines, none where no index lists it.
pub fn signing_indexes(indexes: &[(String, i64)]) -> String {
    if indexes.is_empty() {
        return String::new();
    }
    let mut lines: Vec<String> = indexes
        .iter()
        .map(|(digest, revision)| format!("{digest}@{revision}"))
        .collect();
    lines.sort();
    lines.insert(0, COUNTED_OF_AN_INDEX.to_owned());
    Sha256::digest(lines.join("\n"))
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
