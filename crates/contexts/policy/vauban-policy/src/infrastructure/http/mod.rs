//! Policy's own `/api` routes, HATEOAS: a denial resolves forever at its reference (UX §5.5), and
//! the waiver register is read and changed as the server offers (D-48).

mod denials;
mod waivers;

pub use denials::{DenialsApi, denials_router};
pub use waivers::{
    ConsequenceView, ConsiderWaiver, GrantWaiver, ScopeView, StandingView, WAIVERS, WaiverView,
    WaiversAffordances, WaiversApi, WaiversView, waivers_router,
};

/// Policy's routes as the API document describes them.
pub fn openapi() -> utoipa::openapi::OpenApi {
    let mut document = denials::openapi();
    document.merge(waivers::openapi());
    document
}
