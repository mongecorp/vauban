//! Policy's own `/api` routes, HATEOAS: a denial resolves forever at its reference, and
//! an advisory set says what it did to released artefacts.

mod advisory_sets;
mod denials;

use utoipa::OpenApi;

pub use advisory_sets::{AdvisorySetChangesApi, advisory_set_changes_router};
pub use denials::{DenialsApi, denials_router};

/// Policy's routes as the API document describes them.
pub fn openapi() -> utoipa::openapi::OpenApi {
    let mut document = denials::DenialsDocument::openapi();
    document.merge(advisory_sets::AdvisorySetsDocument::openapi());
    document
}
