//! Provenance's own `/api` routes, HATEOAS: whom a repository trusts to sign, read and declared
//! as the server offers.

mod repository_trust;

use utoipa::OpenApi;

pub use repository_trust::{
    REPOSITORY_TRUST, REPOSITORY_TRUST_OF, RepositoryTrustApi, repository_trust_router,
};

/// Provenance's routes as the API document describes them.
pub fn openapi() -> utoipa::openapi::OpenApi {
    repository_trust::RepositoryTrustDocument::openapi()
}
