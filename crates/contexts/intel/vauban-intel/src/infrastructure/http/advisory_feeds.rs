//! `/api/advisory-feeds`: which feeds the install syncs, how fresh each is, and the advisory set
//! verdicts stand on.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use utoipa::{OpenApi, ToSchema};
use vauban_identity_contract::{Caller, Sessions};

use crate::application::port::{AdvisorySets, FeedRefresh, FeedsAccess};
use crate::application::{AdvisoryFeeds, AdvisoryFeedsError, read_advisory_feeds};

pub const ADVISORY_FEEDS: &str = "/api/advisory-feeds";

/// What reading the feeds needs: where advisory sets are kept, who may read them, and whose
/// session asks.
pub struct AdvisoryFeedsApi<A, F, S> {
    sets: A,
    access: F,
    sessions: S,
}

impl<A, F, S> AdvisoryFeedsApi<A, F, S> {
    pub fn new(sets: A, access: F, sessions: S) -> Self {
        Self {
            sets,
            access,
            sessions,
        }
    }
}

/// The feeds the install syncs, and the advisory set verdicts stand on.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AdvisoryFeedsView {
    pub advisory_set: AdvisorySetView,
    /// By name; empty before the first sync.
    pub feeds: Vec<AdvisoryFeedView>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AdvisorySetView {
    /// 0 before the first sync.
    pub version: i64,
    /// RFC 3339; absent before the first sync.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub committed_at: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AdvisoryFeedView {
    /// As OSV names its ecosystem.
    #[schema(example = "Debian")]
    pub name: String,
    /// RFC 3339.
    #[schema(example = "2026-12-07T11:30:00Z")]
    pub last_refreshed_at: String,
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

/// Which feeds the install syncs and how fresh each is; only an install administrator may read
/// them.
#[utoipa::path(
    get,
    path = ADVISORY_FEEDS,
    operation_id = "read_advisory_feeds",
    tag = "advisory-feeds",
    responses(
        (status = 200, description = "The feeds and the current advisory set", body = AdvisoryFeedsView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "The caller does not administer the install", body = Problem,
         content_type = "application/problem+json"),
        (status = 503, description = "The feeds cannot be read for now", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn read<A: AdvisorySets, F: FeedsAccess, S: Sessions>(
    State(api): State<Arc<AdvisoryFeedsApi<A, F, S>>>,
    headers: HeaderMap,
) -> Response {
    let caller = match caller(&api.sessions, &headers).await {
        Ok(Some(caller)) => caller,
        Ok(None) => {
            return problem(
                StatusCode::UNAUTHORIZED,
                "urn:vauban:problem:session-required",
                "Sign in to read the feeds.",
            );
        }
        Err(()) => return unavailable(),
    };
    match read_advisory_feeds(&api.sets, &api.access, &caller).await {
        Ok(feeds) => Json(view_of(feeds)).into_response(),
        Err(AdvisoryFeedsError::NotAdministrator) => problem(
            StatusCode::FORBIDDEN,
            "urn:vauban:problem:not-install-administrator",
            "Only an install administrator may do this.",
        ),
        Err(AdvisoryFeedsError::Access(_) | AdvisoryFeedsError::Sets(_)) => unavailable(),
    }
}

/// The caller a live session names; none without one, and an error when identity cannot say.
async fn caller(sessions: &impl Sessions, headers: &HeaderMap) -> Result<Option<Caller>, ()> {
    let Some(cookies) = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
    else {
        return Ok(None);
    };
    sessions.caller(cookies).await.map_err(|_| ())
}

fn view_of(feeds: AdvisoryFeeds) -> AdvisoryFeedsView {
    AdvisoryFeedsView {
        advisory_set: AdvisorySetView {
            version: feeds.advisory_set,
            committed_at: feeds.committed_at.map(instant),
        },
        feeds: feeds.feeds.into_iter().map(feed_view).collect(),
    }
}

fn feed_view(refresh: FeedRefresh) -> AdvisoryFeedView {
    AdvisoryFeedView {
        name: refresh.feed,
        last_refreshed_at: instant(refresh.last_refreshed_at),
    }
}

fn instant(at: OffsetDateTime) -> String {
    at.format(&Rfc3339)
        .expect("a stored instant formats as RFC 3339")
}

fn unavailable() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:vauban:problem:feeds-unavailable",
        "The feeds are unavailable for now.",
    )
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

/// The route the feeds are read by.
pub fn advisory_feeds_router<A, F, S>(api: AdvisoryFeedsApi<A, F, S>) -> Router
where
    A: AdvisorySets + 'static,
    F: FeedsAccess + 'static,
    S: Sessions + 'static,
{
    Router::new()
        .route(ADVISORY_FEEDS, get(read::<A, F, S>))
        .with_state(Arc::new(api))
}

#[derive(OpenApi)]
#[openapi(
    paths(read),
    tags((name = "advisory-feeds", description = "The advisory feeds the install syncs."))
)]
struct AdvisoryFeedsDocument;

/// Intel's routes as the API document describes them.
pub fn openapi() -> utoipa::openapi::OpenApi {
    AdvisoryFeedsDocument::openapi()
}
