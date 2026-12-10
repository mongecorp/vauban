//! `/api/advisories/{id}/affected`: what an advisory affects across every held artefact —
//! affected, undetermined, unaffected — for whoever administers the install.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use vauban_identity_contract::Sessions;

use super::advisory_feeds::{Problem, caller, problem};
use crate::application::port::{AdvisoryReference, ResolvedAdvisory};
use crate::application::{
    AffectedAnswer, AffectedArtefact, AffectedByError, AffectedCursor, AffectedGroup, FindAffected,
};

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
    affected: AffectedGroupView,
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

/// The held artefacts the advisory is found in: how many, and a page of them, released first.
#[derive(Debug, Serialize, ToSchema)]
pub struct AffectedGroupView {
    count: u64,
    artefacts: Vec<AffectedArtefactView>,
    links: AffectedLinks,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AffectedArtefactView {
    #[schema(example = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08")]
    digest: String,
    /// Each repository that holds it.
    repositories: Vec<String>,
    /// Held by a repository declared immutable.
    is_released: bool,
    /// The records found in it.
    advisories: Vec<AdvisoryView>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AdvisoryView {
    #[schema(example = "GHSA")]
    feed: String,
    #[schema(example = "GHSA-7fh5-64p2-3v2j")]
    id: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AffectedLinks {
    /// The next page, when more affected artefacts follow.
    #[serde(skip_serializing_if = "Option::is_none")]
    next: Option<Affordance>,
}

/// A transition the server offers: the request that takes it.
#[derive(Debug, Serialize, ToSchema)]
pub struct Affordance {
    #[schema(example = "DELETE")]
    pub method: &'static str,
    #[schema(example = "/api/session")]
    pub href: String,
}

#[derive(Debug, Deserialize)]
pub struct AffectedQuery {
    after: Option<String>,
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

impl From<AdvisoryReference> for AdvisoryView {
    fn from(advisory: AdvisoryReference) -> Self {
        Self {
            feed: advisory.feed,
            id: advisory.id,
        }
    }
}

impl From<AffectedArtefact> for AffectedArtefactView {
    fn from(artefact: AffectedArtefact) -> Self {
        Self {
            digest: artefact.digest,
            repositories: artefact.repositories,
            is_released: artefact.is_released,
            advisories: artefact.advisories.into_iter().map(Into::into).collect(),
        }
    }
}

/// `released:` or `held:`, then the digest of the last artefact listed.
fn cursor_text(cursor: &AffectedCursor) -> String {
    let standing = if cursor.is_released {
        "released"
    } else {
        "held"
    };
    format!("{standing}:{}", cursor.digest)
}

fn cursor_of(text: &str) -> Option<AffectedCursor> {
    let (standing, digest) = text.split_once(':')?;
    let is_released = match standing {
        "released" => true,
        "held" => false,
        _ => return None,
    };
    digest.starts_with("sha256:").then(|| AffectedCursor {
        is_released,
        digest: digest.to_owned(),
    })
}

fn affected_view(id: &str, group: AffectedGroup) -> AffectedGroupView {
    AffectedGroupView {
        count: group.count,
        artefacts: group.artefacts.into_iter().map(Into::into).collect(),
        links: AffectedLinks {
            next: group.next.map(|cursor| Affordance {
                method: "GET",
                href: format!(
                    "{}?after={}",
                    AFFECTED.replace("{id}", id),
                    cursor_text(&cursor)
                ),
            }),
        },
    }
}

fn view_of(id: &str, answer: Option<AffectedAnswer>) -> AffectedView {
    let answer = answer.unwrap_or(AffectedAnswer {
        advisories: Vec::new(),
        affected: AffectedGroup {
            count: 0,
            artefacts: Vec::new(),
            next: None,
        },
        undetermined: 0,
        unaffected: 0,
    });
    AffectedView {
        advisories: answer.advisories.into_iter().map(Into::into).collect(),
        affected: affected_view(id, answer.affected),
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
    params(
        ("id" = String, Path, description = "A CVE, a GHSA or a feed's own advisory id"),
        ("after" = Option<String>, Query, description = "Where the previous page of affected artefacts ended, as its `next` link names it")
    ),
    responses(
        (status = 200, description = "What the advisory affects, in three groups", body = AffectedView),
        (status = 400, description = "The page asked after is not one a `next` link names", body = Problem,
         content_type = "application/problem+json"),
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
    Query(query): Query<AffectedQuery>,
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
    let after = match query.after.as_deref().map(cursor_of) {
        None => None,
        Some(Some(cursor)) => Some(cursor),
        Some(None) => {
            return problem(
                StatusCode::BAD_REQUEST,
                "urn:vauban:problem:cursor-malformed",
                "The page asked after is not one this list offered.",
            );
        }
    };
    match api.question.answer(&caller, &id, after.as_ref()).await {
        Ok(answer) => Json(view_of(&id, answer)).into_response(),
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
