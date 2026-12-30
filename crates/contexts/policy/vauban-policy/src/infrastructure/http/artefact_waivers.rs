//! `/api/artefacts/{digest}/waivers`: in each repository the caller may read that holds an
//! artefact, the live waivers granted there that cover one of its findings.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use utoipa::{OpenApi, ToSchema};
use uuid::Uuid;
use vauban_identity_contract::{PrincipalId, Sessions};
use vauban_intel::contract::{AdvisoryRecords, ArtefactFindings};
use vauban_registry::contract::ArtefactPlacements;
use vauban_storage::contract::Digest;

use super::denials::{Problem, caller, problem, session_required};
use super::waivers::ScopeView;
use crate::application::port::Waivers;
use crate::application::{CoveringWaiver, RepositoryWaivers, artefact_waivers};
use crate::domain::Finding;

const ARTEFACT_WAIVERS: &str = "/api/artefacts/{digest}/waivers";

/// What the artefact's waivers are read from.
pub struct ArtefactWaiversApi<P, F, W, S> {
    placements: P,
    findings: F,
    waivers: W,
    sessions: S,
}

impl<P, F, W, S> ArtefactWaiversApi<P, F, W, S> {
    pub fn new(placements: P, findings: F, waivers: W, sessions: S) -> Self {
        Self {
            placements,
            findings,
            waivers,
            sessions,
        }
    }
}

type Shared<P, F, W, S> = State<Arc<ArtefactWaiversApi<P, F, W, S>>>;

#[derive(Debug, Serialize, ToSchema)]
pub struct ArtefactWaiversView {
    repositories: Vec<RepositoryWaiversView>,
}

/// The waivers granted in one repository holding the artefact that cover some of its findings.
#[derive(Debug, Serialize, ToSchema)]
pub struct RepositoryWaiversView {
    #[schema(example = "released/app")]
    repository: String,
    waivers: Vec<CoveringWaiverView>,
}

/// A live waiver, and the findings of the artefact it covers.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CoveringWaiverView {
    id: Uuid,
    #[schema(example = "CVE-2026-1234")]
    advisory: String,
    scope: ScopeView,
    justification: String,
    /// RFC 3339.
    granted_at: String,
    /// RFC 3339.
    expires_at: String,
    covers: Vec<CoveredFindingView>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CoveredFindingView {
    #[schema(example = "pkg:npm/rxjs@7.8.1")]
    component: String,
    #[schema(example = "app/node_modules/rxjs/package.json")]
    path: String,
}

impl From<RepositoryWaivers> for RepositoryWaiversView {
    fn from(held: RepositoryWaivers) -> Self {
        Self {
            repository: held.repository,
            waivers: held
                .waivers
                .into_iter()
                .map(CoveringWaiverView::from)
                .collect(),
        }
    }
}

impl From<CoveringWaiver> for CoveringWaiverView {
    fn from(covering: CoveringWaiver) -> Self {
        let waiver = covering.waiver;
        Self {
            id: waiver.id,
            advisory: waiver.advisory,
            scope: waiver.scope.into(),
            justification: waiver.justification,
            granted_at: instant(waiver.granted_at),
            expires_at: instant(waiver.expires_at),
            covers: covering.covers.into_iter().map(covered).collect(),
        }
    }
}

fn covered(finding: Finding) -> CoveredFindingView {
    CoveredFindingView {
        component: finding.component,
        path: finding.path,
    }
}

fn instant(at: OffsetDateTime) -> String {
    at.format(&Rfc3339).expect("a recorded time is RFC 3339")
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
        "urn:vauban:problem:waivers-unavailable",
        "The artefact's waivers cannot be read for now.",
    )
}

#[utoipa::path(
    get,
    path = "/api/artefacts/{digest}/waivers",
    operation_id = "read_artefact_waivers",
    tag = "artefacts",
    params(("digest" = String, Path, description = "The artefact's digest, `sha256:` and all")),
    responses(
        (status = 200, description = "In each repository the caller may read, the live waivers covering its findings", body = ArtefactWaiversView),
        (status = 401, description = "No live session", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No artefact the caller may read is known under this digest", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "The waivers cannot be read for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn read<P, F, W, S>(
    State(api): Shared<P, F, W, S>,
    Path(digest): Path<String>,
    headers: HeaderMap,
) -> Response
where
    P: ArtefactPlacements,
    F: ArtefactFindings + AdvisoryRecords,
    W: Waivers,
    S: Sessions,
{
    let Ok(caller) = caller(&api.sessions, &headers).await else {
        return unavailable();
    };
    if caller.principal() == PrincipalId::ANONYMOUS {
        return session_required();
    }
    let Ok(digest) = digest.parse::<Digest>() else {
        return unknown();
    };
    let found = artefact_waivers(
        &api.placements,
        &api.findings,
        &api.waivers,
        &caller,
        &digest,
        OffsetDateTime::now_utc(),
    )
    .await;
    match found {
        Ok(Some(repositories)) => Json(ArtefactWaiversView {
            repositories: repositories
                .into_iter()
                .map(RepositoryWaiversView::from)
                .collect(),
        })
        .into_response(),
        Ok(None) => unknown(),
        Err(error) => {
            tracing::error!(%error, "an artefact's waivers could not be read");
            unavailable()
        }
    }
}

pub fn artefact_waivers_router<P, F, W, S>(api: ArtefactWaiversApi<P, F, W, S>) -> Router
where
    P: ArtefactPlacements + 'static,
    F: ArtefactFindings + AdvisoryRecords + 'static,
    W: Waivers + 'static,
    S: Sessions + 'static,
{
    Router::new()
        .route(ARTEFACT_WAIVERS, get(read::<P, F, W, S>))
        .with_state(Arc::new(api))
}

#[derive(OpenApi)]
#[openapi(paths(read))]
pub(super) struct ArtefactWaiversDocument;
