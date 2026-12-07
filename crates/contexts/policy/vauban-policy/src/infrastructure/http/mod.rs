//! Policy's own `/api` routes, HATEOAS: a denial resolves forever at its reference,
//! the waiver register is read and changed as the server offers, and an advisory set says
//! what it did to released artefacts.

mod advisory_sets;
mod denials;
mod waivers;

use utoipa::OpenApi;

pub use advisory_sets::{AdvisorySetChangesApi, advisory_set_changes_router};
pub use denials::{DenialsApi, denials_router};
pub use waivers::{
    ConsequenceView, ConsiderWaiver, GrantWaiver, ScopeView, StandingView, WAIVERS, WaiverView,
    WaiversAffordances, WaiversApi, WaiversView, waivers_router,
};

/// Policy's routes as the API document describes them.
pub fn openapi() -> utoipa::openapi::OpenApi {
    let mut document = denials::DenialsDocument::openapi();
    document.merge(waivers::openapi());
    document.merge(advisory_sets::AdvisorySetsDocument::openapi());
    document
}
