//! `/api/artefacts/{digest}/findings`: the advisories that affect what an artefact the caller may
//! read is made of.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use utoipa::ToSchema;
use vauban_identity_contract::{Caller, Sessions};
use vauban_registry::contract::ArtefactPlacements;
use vauban_storage::contract::Digest;

use super::advisory_feeds::{Problem, caller, problem};
use crate::application::artefact_findings;
use crate::contract::{ArtefactFindings, PublishedFinding};

pub const ARTEFACT_FINDINGS: &str = "/api/artefacts/{digest}/findings";

/// What the findings route answers from: where the caller may read the artefact, its findings,
/// and who is calling.
pub struct ArtefactFindingsApi<P, F, S> {
    placements: P,
    findings: F,
    sessions: S,
}

impl<P, F, S> ArtefactFindingsApi<P, F, S> {
    pub fn new(placements: P, findings: F, sessions: S) -> Self {
        Self {
            placements,
            findings,
            sessions,
        }
    }
}

type Shared<P, F, S> = State<Arc<ArtefactFindingsApi<P, F, S>>>;

#[derive(Debug, Serialize, ToSchema)]
pub struct ArtefactFindingsView {
    findings: Vec<FindingView>,
}

/// An advisory that affects a component at one path of the artefact.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FindingView {
    #[schema(example = "GHSA-7fh5-64p2-3v2j")]
    advisory: String,
    #[schema(example = "GHSA")]
    feed: String,
    #[schema(example = "pkg:npm/rxjs@7.8.1")]
    component: String,
    #[schema(example = "app/node_modules/rxjs/package.json")]
    path: String,
    /// As the feed states it; absent when it states none.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "HIGH")]
    severity: Option<String>,
    /// The first version that fixes it; absent when none is published.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "7.8.2")]
    fixed_version: Option<String>,
    /// False where the component's version or the advisory's bounds could not be ordered: the
    /// advisory may affect it.
    is_version_compared: bool,
}

impl From<PublishedFinding> for FindingView {
    fn from(finding: PublishedFinding) -> Self {
        Self {
            advisory: finding.advisory,
            feed: finding.feed,
            component: finding.component,
            path: finding.path,
            severity: finding.severity,
            fixed_version: finding.fixed_version,
            is_version_compared: finding.is_version_compared,
        }
    }
}

/// One answer for an artefact never held and one the caller may read nowhere.
fn unknown() -> Response {
    problem(
        StatusCode::NOT_FOUND,
        "urn:vauban:problem:artefact-unknown",
        "No artefact you may read is known under this name.",
    )
}

fn unavailable() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:vauban:problem:findings-unavailable",
        "The artefact's findings cannot be read for now.",
    )
}

#[utoipa::path(
    get,
    path = ARTEFACT_FINDINGS,
    operation_id = "read_artefact_findings",
    tag = "artefacts",
    params(("digest" = String, Path, description = "The artefact's digest, `sha256:` and all")),
    responses(
        (status = 200, description = "The advisories that affect what the artefact is made of", body = ArtefactFindingsView),
        (status = 404, description = "No artefact the caller may read is known under this digest", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "The findings cannot be read for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn read<P, F, S>(
    State(api): Shared<P, F, S>,
    Path(digest): Path<String>,
    headers: HeaderMap,
) -> Response
where
    P: ArtefactPlacements,
    F: ArtefactFindings,
    S: Sessions,
{
    let Ok(caller) = caller(&api.sessions, &headers).await else {
        return unavailable();
    };
    let caller = caller.unwrap_or_else(Caller::anonymous);
    let Ok(digest) = digest.parse::<Digest>() else {
        return unknown();
    };
    match artefact_findings(&api.placements, &api.findings, &caller, &digest).await {
        Ok(Some(findings)) => Json(ArtefactFindingsView {
            findings: findings.into_iter().map(FindingView::from).collect(),
        })
        .into_response(),
        Ok(None) => unknown(),
        Err(_) => unavailable(),
    }
}

pub fn artefact_findings_router<P, F, S>(api: ArtefactFindingsApi<P, F, S>) -> Router
where
    P: ArtefactPlacements + 'static,
    F: ArtefactFindings + 'static,
    S: Sessions + 'static,
{
    Router::new()
        .route(ARTEFACT_FINDINGS, get(read::<P, F, S>))
        .with_state(Arc::new(api))
}
