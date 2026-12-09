//! What the registry asks policy where an artefact may be refused.

mod enforcement;
mod impact;

pub use enforcement::{
    DenialReference, Enforcement, PromotionDecision, PromotionGate, PullDecision, Refusal,
    RefusalKind, Unevaluable,
};
pub use impact::{Impact, ImpactPreview, PreviewUnavailable, RuleCount};
