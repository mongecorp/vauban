use axum::Json;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use utoipa::ToSchema;
use vauban_identity_contract::{Caller, Sessions};

/// An RFC 9457 problem: a stable `type`, and a `detail` a person can read.
#[derive(Debug, Serialize, ToSchema)]
pub struct Problem {
    #[serde(rename = "type")]
    #[schema(example = "urn:vauban:problem:session-required")]
    pub kind: String,
    pub detail: &'static str,
    pub status: u16,
}

/// The caller a live session names; none without one, and an error when identity cannot say.
pub(super) async fn caller(
    sessions: &impl Sessions,
    headers: &HeaderMap,
) -> Result<Option<Caller>, ()> {
    let Some(cookies) = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
    else {
        return Ok(None);
    };
    sessions.caller(cookies).await.map_err(|_| ())
}

pub(super) fn problem(status: StatusCode, kind: &'static str, detail: &'static str) -> Response {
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

pub(super) fn session_required(detail: &'static str) -> Response {
    problem(
        StatusCode::UNAUTHORIZED,
        "urn:vauban:problem:session-required",
        detail,
    )
}

pub(super) fn not_administrator() -> Response {
    problem(
        StatusCode::FORBIDDEN,
        "urn:vauban:problem:not-install-administrator",
        "Only an install administrator may do this.",
    )
}

pub(super) fn administration_unknown() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:vauban:problem:identity-unavailable",
        "Who administers the install cannot be decided for now.",
    )
}
