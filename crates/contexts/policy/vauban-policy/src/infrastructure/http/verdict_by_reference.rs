//! `/api/verdict`: the verdict a pull of a reference, a tag or a digest, from one repository
//! would meet.

use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use time::OffsetDateTime;
use utoipa::{IntoParams, OpenApi};
use vauban_identity_contract::Sessions;
use vauban_registry::contract::{ArtefactPlacements, ArtefactTags};

use super::artefact_verdicts::{RepositoryVerdictView, unknown};
use super::denials::{Problem, caller, problem};
use crate::application::port::ForeseeJudgement;
use crate::application::verdict_by_reference;

pub const VERDICT: &str = "/api/verdict";

/// The RFC 6570 template a client expands to read a verdict by reference.
pub const VERDICT_BY_REFERENCE: &str = "/api/verdict{?repository,reference}";

/// What the verdict route answers from.
pub struct VerdictByReferenceApi<P, J, S> {
    placements: P,
    judging: J,
    sessions: S,
}

impl<P, J, S> VerdictByReferenceApi<P, J, S> {
    pub fn new(placements: P, judging: J, sessions: S) -> Self {
        Self {
            placements,
            judging,
            sessions,
        }
    }
}

type Shared<P, J, S> = State<Arc<VerdictByReferenceApi<P, J, S>>>;

#[derive(Debug, Deserialize, IntoParams)]
pub(super) struct ReferenceQuery {
    /// The repository's name, slashes and all.
    repository: String,
    /// A tag, or a digest with `sha256:` and all.
    reference: String,
}

fn unavailable() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:vauban:problem:verdict-unavailable",
        "The verdict cannot be read for now.",
    )
}

#[utoipa::path(
    get,
    path = "/api/verdict",
    operation_id = "read_verdict_by_reference",
    tag = "artefacts",
    params(ReferenceQuery),
    responses(
        (status = 200, description = "The verdict a pull of the reference from the repository would meet", body = RepositoryVerdictView),
        (status = 404, description = "The repository holds nothing the caller may read under this reference", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "The verdict cannot be read for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn read<P, J, S>(
    State(api): Shared<P, J, S>,
    Query(query): Query<ReferenceQuery>,
    headers: HeaderMap,
) -> Response
where
    P: ArtefactPlacements + ArtefactTags,
    J: ForeseeJudgement,
    S: Sessions,
{
    let Ok(caller) = caller(&api.sessions, &headers).await else {
        return unavailable();
    };
    let judged = verdict_by_reference(
        &api.placements,
        &api.judging,
        &caller,
        &query.repository,
        &query.reference,
        OffsetDateTime::now_utc(),
    )
    .await;
    match judged {
        Ok(Some(verdict)) => Json(RepositoryVerdictView::from(verdict)).into_response(),
        Ok(None) => unknown(),
        Err(error) => {
            tracing::error!(%error, "a verdict could not be read by reference");
            unavailable()
        }
    }
}

pub fn verdict_by_reference_router<P, J, S>(api: VerdictByReferenceApi<P, J, S>) -> Router
where
    P: ArtefactPlacements + ArtefactTags + 'static,
    J: ForeseeJudgement + 'static,
    S: Sessions + 'static,
{
    Router::new()
        .route(VERDICT, get(read::<P, J, S>))
        .with_state(Arc::new(api))
}

#[derive(OpenApi)]
#[openapi(paths(read))]
pub(super) struct VerdictByReferenceDocument;
