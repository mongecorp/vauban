//! What the registry asks policy where an artefact may be refused.

mod addresses;
mod enforcement;
mod impact;

pub use addresses::{INHERITED_RULES, inherited_rules_of, verdicts_of, waivers_of};
pub use enforcement::{
    DenialReference, Enforcement, PromotionDecision, PromotionGate, PromotionPreview, PullDecision,
    Refusal, RefusalKind, Unevaluable,
};
pub use impact::{Impact, ImpactPreview, PreviewUnavailable, RuleCount};
