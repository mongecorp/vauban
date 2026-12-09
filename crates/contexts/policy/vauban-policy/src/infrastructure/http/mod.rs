//! Policy's own `/api` routes, HATEOAS: a denial resolves forever at its reference,
//! the waiver register is read and changed as the server offers, and an advisory set says
//! what it did to released artefacts.

mod advisory_sets;
mod denials;
mod waivers;

use utoipa::OpenApi;

pub use advisory_sets::{AdvisorySetChangesApi, advisory_set_changes_router};
pub use denials::{DENIAL, DenialsApi, denials_router};
pub use waivers::{
    ConsequenceView, ConsiderWaiver, GrantWaiver, ScopeView, StandingView, WAIVERS, WaiverView,
    WaiversAffordances, WaiversApi, WaiversView, waivers_router,
};

/// Policy's routes as the API document describes them.
pub fn openapi() -> utoipa::openapi::OpenApi {
    vauban_openapi::fold([
        denials::openapi(),
        waivers::openapi(),
        advisory_sets::AdvisorySetsDocument::openapi(),
    ])
    .expect(
        "no two of policy's documents define a schema differently or declare the same operation id",
    )
}
