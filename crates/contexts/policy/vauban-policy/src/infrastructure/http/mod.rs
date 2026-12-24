//! Policy's own `/api` routes, HATEOAS: a denial resolves forever at its reference,
//! the waiver register is read and changed as the server offers, an advisory set says
//! what it did to released artefacts, and a draft policy is previewed before it is imported.

mod advisory_sets;
mod artefact_verdicts;
mod artefact_waivers;
mod denials;
mod policy;
mod policy_previews;
mod supplied_composition;
mod verdict_by_reference;
mod waivers;

use utoipa::OpenApi;

pub use advisory_sets::{ADVISORY_SET_CHANGES, AdvisorySetChangesApi, advisory_set_changes_router};
pub use artefact_verdicts::{ArtefactVerdictsApi, artefact_verdicts_router};
pub use artefact_waivers::{ArtefactWaiversApi, artefact_waivers_router};
pub use denials::{DENIAL, DenialsApi, denials_router};
pub use policy::{InheritedRulesApi, POLICY, PolicyApi, inherited_rules_router, policy_router};
pub use policy_previews::{
    POLICY_PREVIEW, POLICY_PREVIEWS, PolicyPreviewsApi, policy_previews_router,
};
pub use verdict_by_reference::{
    VERDICT, VERDICT_BY_REFERENCE, VerdictByReferenceApi, verdict_by_reference_router,
};
pub use waivers::{
    ConsequenceView, ConsiderWaiver, GrantWaiver, ScopeView, StandingView, WAIVERS, WaiverView,
    WaiversAffordances, WaiversApi, WaiversView, waivers_router,
};

/// Policy's routes as the API document describes them.
pub fn openapi() -> utoipa::openapi::OpenApi {
    vauban_openapi::fold([
        denials::openapi(),
        artefact_verdicts::ArtefactVerdictsDocument::openapi(),
        artefact_waivers::ArtefactWaiversDocument::openapi(),
        waivers::openapi(),
        advisory_sets::AdvisorySetsDocument::openapi(),
        policy_previews::PolicyPreviewsDocument::openapi(),
        policy::PolicyDocument::openapi(),
        verdict_by_reference::VerdictByReferenceDocument::openapi(),
    ])
    .expect(
        "no two of policy's documents define a schema differently or declare the same operation id",
    )
}
