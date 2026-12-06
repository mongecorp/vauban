//! `/api/denials/{reference}`: a refusal's permanent address, the one a CLI error prints (V-M).

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use time::format_description::well_known::Rfc3339;
use utoipa::{OpenApi, ToSchema};
use vauban_identity_contract::{Caller, Sessions};

use crate::application::port::{DenialAccess, Denials};
use crate::application::read_denial;
use crate::domain::Denial;

pub const DENIAL: &str = "/api/denials/{reference}";

/// What the denial routes answer from.
pub struct DenialsApi<D, A, S> {
    denials: D,
    access: A,
    sessions: S,
}

impl<D, A, S> DenialsApi<D, A, S> {
    pub fn new(denials: D, access: A, sessions: S) -> Self {
        Self {
            denials,
            access,
            sessions,
        }
    }
}

/// A transition the server offers: the request that takes it.
#[derive(Debug, Serialize, ToSchema)]
pub struct Affordance {
    #[schema(example = "DELETE")]
    pub method: &'static str,
    #[schema(example = "/api/session")]
    pub href: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DenialLinks {
    #[serde(rename = "self")]
    own: Affordance,
}

/// Why something may not pass: the rule that fired, the finding behind it, who set the rule and
/// when (SAD §8.6).
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DenialView {
    #[schema(example = "dn_0190f3a2b7c84d1e9f00a1b2c3d4e5f6")]
    reference: String,
    #[schema(example = "no-critical")]
    rule: String,
    rule_author: String,
    /// RFC 3339.
    rule_modified_at: String,
    /// Absent for a rule judging no advisory.
    #[serde(skip_serializing_if = "Option::is_none")]
    advisory: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    component: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    links: DenialLinks,
}

impl From<Denial> for DenialView {
    fn from(denial: Denial) -> Self {
        let href = DENIAL.replace("{reference}", denial.reference.as_str());
        Self {
            reference: denial.reference.as_str().to_owned(),
            rule: denial.rule,
            rule_author: denial.rule_author,
            rule_modified_at: denial
                .rule_modified_at
                .format(&Rfc3339)
                .expect("a kept instant renders as RFC 3339"),
            advisory: denial.advisory,
            component: denial.component,
            path: denial.path,
            links: DenialLinks {
                own: Affordance {
                    method: "GET",
                    href,
                },
            },
        }
    }
}

/// An RFC 9457 problem: a stable `type`, and a `detail` a person can read.
#[derive(Debug, Serialize, ToSchema)]
pub struct Problem {
    #[serde(rename = "type")]
    #[schema(example = "urn:vauban:problem:session-required")]
    pub kind: String,
    pub detail: &'static str,
    pub status: u16,
}

fn problem(status: StatusCode, kind: &'static str, detail: &'static str) -> Response {
    let body = Problem {
        kind: kind.to_owned(),
        detail,
        status: status.as_u16(),
    };
    (
        status,
        [(header::CONTENT_TYPE, "application/problem+json")],
        Json(body),
    )
        .into_response()
}

/// One answer for a reference never minted and one the caller may not read, so the existence of a
/// refusal is never revealed (D-41).
fn unknown() -> Response {
    problem(
        StatusCode::NOT_FOUND,
        "urn:vauban:problem:denial-unknown",
        "No denial you may read is known under this reference.",
    )
}

fn unavailable() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:vauban:problem:denials-unavailable",
        "Denials cannot be read for now.",
    )
}

#[utoipa::path(
    get,
    path = DENIAL,
    tag = "denials",
    params(("reference" = String, Path, description = "The denial's permanent reference, `dn_…`")),
    responses(
        (status = 200, description = "The denial", body = DenialView),
        (status = 404, description = "No denial the caller may read is known under this reference", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Denials cannot be read for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn read<D: Denials, A: DenialAccess, S: Sessions>(
    State(api): State<Arc<DenialsApi<D, A, S>>>,
    Path(reference): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Ok(caller) = caller(&api.sessions, &headers).await else {
        return unavailable();
    };
    match read_denial(&api.denials, &api.access, &caller, &reference).await {
        Ok(Some(denial)) => Json(DenialView::from(denial)).into_response(),
        Ok(None) => unknown(),
        Err(error) => {
            tracing::error!(%error, "a denial could not be read");
            unavailable()
        }
    }
}

/// Who the session names, or the anonymous principal without one: an address a CLI prints is
/// readable as far as anonymous read reaches.
async fn caller(sessions: &impl Sessions, headers: &HeaderMap) -> Result<Caller, ()> {
    let Some(cookies) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) else {
        return Ok(Caller::anonymous());
    };
    match sessions.caller(cookies).await {
        Ok(caller) => Ok(caller.unwrap_or_else(Caller::anonymous)),
        Err(error) => {
            tracing::error!(%error, "the caller of a denial could not be told");
            Err(())
        }
    }
}

pub fn denials_router<D, A, S>(api: DenialsApi<D, A, S>) -> Router
where
    D: Denials + 'static,
    A: DenialAccess + 'static,
    S: Sessions + 'static,
{
    Router::new()
        .route(DENIAL, get(read::<D, A, S>))
        .with_state(Arc::new(api))
}

#[derive(OpenApi)]
#[openapi(
    paths(read),
    tags((name = "denials", description = "A refusal's permanent address: the rule, the finding and who set the rule."))
)]
struct DenialsDocument;

/// The denial routes as the API document describes them.
pub fn openapi() -> utoipa::openapi::OpenApi {
    DenialsDocument::openapi()
}
