//! `/api/advisories/{id}/affected`: what an advisory affects across every held artefact —
//! affected, undetermined, unaffected — for whoever administers the install.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use utoipa::ToSchema;
use vauban_identity_contract::Sessions;

use super::advisory_feeds::{Problem, caller, problem};
use crate::application::port::ResolvedAdvisory;
use crate::application::{AffectedAnswer, AffectedByError, FindAffected};

pub const AFFECTED: &str = "/api/advisories/{id}/affected";

pub struct AffectedApi<Q, S> {
    question: Q,
    sessions: S,
}

impl<Q, S> AffectedApi<Q, S> {
    pub fn new(question: Q, sessions: S) -> Self {
        Self { question, sessions }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AffectedView {
    /// The records the id names, in each feed that keeps one; none for an id no feed knows.
    advisories: Vec<ResolvedAdvisoryView>,
    affected: GroupView,
    /// Held, not found affected, and of a composition not known complete.
    undetermined: GroupView,
    unaffected: GroupView,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedAdvisoryView {
    #[schema(example = "GHSA")]
    feed: String,
    #[schema(example = "GHSA-7fh5-64p2-3v2j")]
    id: String,
    is_withdrawn: bool,
}

/// How many held artefacts stand in one group, each counted once.
#[derive(Debug, Serialize, ToSchema)]
pub struct GroupView {
    count: u64,
}

impl From<ResolvedAdvisory> for ResolvedAdvisoryView {
    fn from(resolved: ResolvedAdvisory) -> Self {
        Self {
            feed: resolved.advisory.feed,
            id: resolved.advisory.id,
            is_withdrawn: resolved.is_withdrawn,
        }
    }
}

fn view_of(answer: Option<AffectedAnswer>) -> AffectedView {
    let answer = answer.unwrap_or(AffectedAnswer {
        advisories: Vec::new(),
        affected: 0,
        undetermined: 0,
        unaffected: 0,
    });
    AffectedView {
        advisories: answer.advisories.into_iter().map(Into::into).collect(),
        affected: GroupView {
            count: answer.affected,
        },
        undetermined: GroupView {
            count: answer.undetermined,
        },
        unaffected: GroupView {
            count: answer.unaffected,
        },
    }
}

fn unavailable() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:vauban:problem:affected-unavailable",
        "What the advisory affects cannot be read for now.",
    )
}

#[utoipa::path(
    get,
    path = AFFECTED,
    operation_id = "read_affected",
    tag = "advisories",
    params(("id" = String, Path, description = "A CVE, a GHSA or a feed's own advisory id")),
    responses(
        (status = 200, description = "What the advisory affects, in three groups", body = AffectedView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "The caller does not administer the install", body = Problem,
         content_type = "application/problem+json"),
        (status = 503, description = "What the advisory affects cannot be read for now", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn read<Q: FindAffected, S: Sessions>(
    State(api): State<Arc<AffectedApi<Q, S>>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let caller = match caller(&api.sessions, &headers).await {
        Ok(Some(caller)) => caller,
        Ok(None) => {
            return problem(
                StatusCode::UNAUTHORIZED,
                "urn:vauban:problem:session-required",
                "Sign in to ask what an advisory affects.",
            );
        }
        Err(()) => return unavailable(),
    };
    match api.question.answer(&caller, &id).await {
        Ok(answer) => Json(view_of(answer)).into_response(),
        Err(AffectedByError::NotAdministrator) => problem(
            StatusCode::FORBIDDEN,
            "urn:vauban:problem:not-install-administrator",
            "Only an install administrator may do this.",
        ),
        Err(_) => unavailable(),
    }
}

pub fn affected_router<Q, S>(api: AffectedApi<Q, S>) -> Router
where
    Q: FindAffected + 'static,
    S: Sessions + 'static,
{
    Router::new()
        .route(AFFECTED, get(read::<Q, S>))
        .with_state(Arc::new(api))
}
