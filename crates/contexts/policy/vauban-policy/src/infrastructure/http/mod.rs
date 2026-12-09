//! Policy's own `/api` routes, HATEOAS: a denial resolves forever at its reference, and
//! the waiver register is read and changed as the server offers.

mod denials;
mod waivers;

pub use denials::{DENIAL, DenialsApi, denials_router};
pub use waivers::{
    ConsequenceView, ConsiderWaiver, GrantWaiver, ScopeView, StandingView, WAIVERS, WaiverView,
    WaiversAffordances, WaiversApi, WaiversView, waivers_router,
};

/// Policy's routes as the API document describes them.
pub fn openapi() -> utoipa::openapi::OpenApi {
    vauban_openapi::fold([denials::openapi(), waivers::openapi()]).expect(
        "no two of policy's documents define a schema differently or declare the same operation id",
    )
}
