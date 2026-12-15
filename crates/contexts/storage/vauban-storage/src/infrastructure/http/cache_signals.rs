//! `/api/cache-signals`: what the read cache did over the last day, across every replica.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use time::OffsetDateTime;
use utoipa::ToSchema;
use vauban_identity_contract::Sessions;

use super::problem::{
    Problem, administration_unknown, caller, not_administrator, problem, session_required,
};
use crate::application::port::{CacheSignalActivity, InstallAdministration};
use crate::application::{SIGNALLED_OVER, read_cache_signals};

pub const CACHE_SIGNALS: &str = "/api/cache-signals";

/// What every replica's read cache did over the last `hours`; how full it is is not a signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
pub struct CacheSignalsView {
    #[schema(example = 24)]
    pub hours: u8,
    /// Reads served from the cache.
    pub hits: u64,
    /// Entries evicted to admit others.
    pub evictions: u64,
    /// Reads served around a cache error.
    pub bypasses: u64,
}

struct CacheSignalsApi<C, S, A> {
    activity: C,
    sessions: S,
    administration: A,
}

/// What the read cache did over the last day; only an install administrator may read it.
#[utoipa::path(
    get,
    path = CACHE_SIGNALS,
    operation_id = "read_cache_signals",
    tag = "operations",
    responses(
        (status = 200, description = "The read cache's hits, evictions and bypasses over the last day", body = CacheSignalsView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "The caller does not administer the install", body = Problem,
         content_type = "application/problem+json"),
        (status = 503, description = "Who administers the install, or the signals, cannot be read for now", body = Problem,
         content_type = "application/problem+json")
    )
)]
async fn read<C: CacheSignalActivity, S: Sessions, A: InstallAdministration>(
    State(api): State<Arc<CacheSignalsApi<C, S, A>>>,
    headers: HeaderMap,
) -> Response {
    let caller = match caller(&api.sessions, &headers).await {
        Ok(Some(caller)) => caller,
        Ok(None) => return session_required("Sign in to read what the read cache did."),
        Err(()) => return administration_unknown(),
    };
    match api.administration.is_administering(&caller).await {
        Ok(true) => {}
        Ok(false) => return not_administrator(),
        Err(_) => return administration_unknown(),
    }
    match read_cache_signals(&api.activity, OffsetDateTime::now_utc()).await {
        Ok(signals) => Json(CacheSignalsView {
            hours: u8::try_from(SIGNALLED_OVER.whole_hours()).expect("a day's hours fit a byte"),
            hits: signals.hits,
            evictions: signals.evictions,
            bypasses: signals.bypasses,
        })
        .into_response(),
        Err(_) => problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "urn:vauban:problem:cache-signals-unavailable",
            "What the read cache did cannot be read for now.",
        ),
    }
}

/// The route the read cache's signals are read by.
pub fn cache_signals_router<C, S, A>(activity: C, sessions: S, administration: A) -> Router
where
    C: CacheSignalActivity + 'static,
    S: Sessions + 'static,
    A: InstallAdministration + 'static,
{
    Router::new()
        .route(CACHE_SIGNALS, get(read::<C, S, A>))
        .with_state(Arc::new(CacheSignalsApi {
            activity,
            sessions,
            administration,
        }))
}
