//! Intel's routes under `/api`.

mod advisory_feeds;
mod affected;
mod artefact_findings;

use utoipa::OpenApi;

pub use advisory_feeds::{
    ADVISORY_FEEDS, AdvisoryFeedView, AdvisoryFeedsApi, AdvisoryFeedsView, AdvisorySetView,
    advisory_feeds_router,
};
pub use affected::{AFFECTED, AffectedApi, AffectedView, affected_router};
pub use artefact_findings::{
    ARTEFACT_FINDINGS, ArtefactFindingsApi, ArtefactFindingsView, FindingView,
    artefact_findings_router,
};

#[derive(OpenApi)]
#[openapi(
    paths(advisory_feeds::read, affected::read, artefact_findings::read),
    tags(
        (name = "advisory-feeds", description = "The advisory feeds the install syncs."),
        (name = "advisories", description = "What an advisory affects across the install.")
    )
)]
struct IntelDocument;

/// Intel's routes as the API document describes them.
pub fn openapi() -> utoipa::openapi::OpenApi {
    IntelDocument::openapi()
}
