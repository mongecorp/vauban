//! What the registry asks policy where an artefact may be refused.

mod addresses;
mod enforcement;
mod impact;
mod verdict_inputs;
mod verdict_states;
mod waivers_in_force;

pub use addresses::{INHERITED_RULES, inherited_rules_of, verdicts_of, waivers_of};
pub use enforcement::{
    DenialReference, Enforcement, PromotionDecision, PromotionGate, PromotionPreview, PullDecision,
    Refusal, RefusalKind, Unevaluable,
};
pub use impact::{Impact, ImpactPreview, PreviewUnavailable, RuleCount};
pub use verdict_inputs::{ChangedInput, JudgedUpTo, VERDICT_INPUTS_CHANGED, VerdictInputsChanged};
pub use verdict_states::{HeldArtefact, VerdictState, VerdictStates, VerdictStatesUnavailable};
pub use waivers_in_force::{HeldFinding, WaiversInForce, WaiversInForceUnavailable};
