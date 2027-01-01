//! Intel's routes under `/api`.

mod advisory_feeds;
mod affected;
mod artefact_findings;
mod findings_register;
mod known_advisories;

use utoipa::OpenApi;

pub use advisory_feeds::{
    ADVISORY_FEEDS, AdvisoryFeedView, AdvisoryFeedsApi, AdvisoryFeedsView, AdvisorySetView,
    advisory_feeds_router,
};
pub use affected::{AFFECTED, AffectedApi, AffectedView, affected_router};
pub use artefact_findings::{
    ARTEFACT_FINDINGS, ArtefactFindingsApi, ArtefactFindingsView, FindingView, ImageFindingsView,
    artefact_findings_router,
};
pub use findings_register::{
    FINDINGS_REGISTER, FindingsRegisterApi, FindingsRegisterView, FindingsTotalView,
    RegisteredAdvisoryView, findings_register_router,
};
pub use known_advisories::{
    KNOWN_ADVISORIES, KnownAdvisoriesApi, KnownAdvisoriesTotalView, KnownAdvisoriesView,
    KnownAdvisoryView, known_advisories_router,
};

#[derive(OpenApi)]
#[openapi(
    paths(
        advisory_feeds::read,
        affected::read,
        artefact_findings::read,
        findings_register::read,
        findings_register::total,
        known_advisories::read,
        known_advisories::total
    ),
    tags(
        (name = "advisory-feeds", description = "The advisory feeds the install syncs."),
        (name = "advisories", description = "The advisories kept, and what each affects across the install.")
    )
)]
struct IntelDocument;

/// Intel's routes as the API document describes them.
pub fn openapi() -> utoipa::openapi::OpenApi {
    IntelDocument::openapi()
}
