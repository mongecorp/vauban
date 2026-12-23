//! Provenance's own `/api` routes, HATEOAS: whom a repository trusts to sign, read and declared
//! as the server offers, and the provenances and signatures attached to an artefact.

mod artefact_provenance;
mod artefact_signatures;
mod repository_trust;

use utoipa::OpenApi;

pub use artefact_provenance::{
    ARTEFACT_PROVENANCE, ArtefactProvenanceApi, ArtefactProvenanceView, artefact_provenance_router,
};
pub use artefact_signatures::{
    ARTEFACT_SIGNATURES, ArtefactSignaturesApi, ArtefactSignaturesView, artefact_signatures_router,
};
pub use repository_trust::{
    REPOSITORY_TRUST, REPOSITORY_TRUST_OF, RepositoryTrustApi, repository_trust_router,
};

#[derive(OpenApi)]
#[openapi(
    paths(
        artefact_provenance::read,
        artefact_signatures::read,
        repository_trust::read,
        repository_trust::declare
    ),
    tags((name = "repository trust", description = "Whom a repository trusts to sign, read and declared over the version read."))
)]
struct ProvenanceDocument;

/// Provenance's routes as the API document describes them.
pub fn openapi() -> utoipa::openapi::OpenApi {
    ProvenanceDocument::openapi()
}
