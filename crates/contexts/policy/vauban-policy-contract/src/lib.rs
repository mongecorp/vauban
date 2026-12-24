//! What the registry asks policy where an artefact may be refused.

mod addresses;
mod artefacts_unjudged;
mod enforced_repository_judging;
mod enforcement;
mod impact;
mod judged_on_claims;
mod policy_preview_page;
mod released_judging;
mod verdict_inputs;
mod verdict_states;
mod verdicts_wanted;
mod waiver_expiry_reached;
mod waivers_in_force;

pub use addresses::{INHERITED_RULES, POLICY, inherited_rules_of, verdicts_of, waivers_of};
pub use artefacts_unjudged::{ARTEFACTS_UNJUDGED, ArtefactsUnjudged};
pub use enforced_repository_judging::{ENFORCED_REPOSITORY_JUDGING, EnforcedRepositoryJudging};
pub use enforcement::{
    DenialReference, Enforcement, EvaluationStep, PromotionDecision, PromotionGate,
    PromotionPreview, PullDecision, PulledArtefact, Refusal, RefusalKind, Undecided, Unevaluable,
};
pub use impact::{Impact, ImpactPreview, PreviewUnavailable, RuleCount};
pub use judged_on_claims::{ArtefactsJudgedOnClaims, JudgedOnClaims, JudgedOnClaimsUnavailable};
pub use policy_preview_page::{POLICY_PREVIEW_PAGE, PolicyPreviewPage};
pub use released_judging::{RELEASED_JUDGING, ReleasedJudging};
pub use verdict_inputs::{
    COMPONENTS_KNOWN_JUDGING, ChangedInput, JUDGING_UPGRADED, JudgedUpTo, VERDICT_INPUTS_CHANGED,
    VerdictInputsChanged,
};
pub use verdict_states::{HeldArtefact, VerdictState, VerdictStates, VerdictStatesUnavailable};
pub use verdicts_wanted::{VERDICTS_WANTED, VerdictsWanted, WantedVerdict};
pub use waiver_expiry_reached::{WAIVER_EXPIRY_REACHED, WaiverExpiryReached};
pub use waivers_in_force::{HeldFinding, WaiversInForce, WaiversInForceUnavailable};
