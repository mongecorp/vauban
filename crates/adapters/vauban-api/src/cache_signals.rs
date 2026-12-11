//! `/api/cache-signals`: what the read cache did over the last day, across every replica.
//! Assembled here from what the composition root was given, as the outbound destinations are.

use std::future::Future;
use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use utoipa::ToSchema;
use vauban_identity_contract::Sessions;

use crate::outbound_destinations::{InstallAdministration, Problem, caller, problem};

pub const CACHE_SIGNALS: &str = "/api/cache-signals";

/// How many hours back the signals are counted.
pub const SIGNALLED_OVER_HOURS: u8 = 24;

/// What every replica's read cache did over the last [`SIGNALLED_OVER_HOURS`]; how full it is
/// is not a signal.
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

/// What the read cache did over the last [`SIGNALLED_OVER_HOURS`].
pub trait CacheSignalsOfTheDay: Send + Sync {
    fn signals(
        &self,
    ) -> impl Future<Output = Result<CacheSignalsView, CacheSignalsUnavailable>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the read cache's signals cannot be read: {0}")]
pub struct CacheSignalsUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);

pub(crate) struct CacheSignalsApi<C, S, A> {
    signals: C,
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
pub(crate) async fn read<C: CacheSignalsOfTheDay, S: Sessions, A: InstallAdministration>(
    State(api): State<Arc<CacheSignalsApi<C, S, A>>>,
    headers: HeaderMap,
) -> Response {
    let caller = match caller(&api.sessions, &headers).await {
        Ok(Some(caller)) => caller,
        Ok(None) => {
            return problem(
                StatusCode::UNAUTHORIZED,
                "urn:vauban:problem:session-required",
                "Sign in to read what the read cache did.",
            );
        }
        Err(()) => return administration_unknown(),
    };
    match api.administration.is_administering(&caller).await {
        Ok(true) => {}
        Ok(false) => {
            return problem(
                StatusCode::FORBIDDEN,
                "urn:vauban:problem:not-install-administrator",
                "Only an install administrator may do this.",
            );
        }
        Err(_) => return administration_unknown(),
    }
    match api.signals.signals().await {
        Ok(signals) => Json(signals).into_response(),
        Err(_) => problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "urn:vauban:problem:cache-signals-unavailable",
            "What the read cache did cannot be read for now.",
        ),
    }
}

fn administration_unknown() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:vauban:problem:identity-unavailable",
        "Who administers the install cannot be decided for now.",
    )
}

/// The route the read cache's signals are read by, answering what the composition root was given.
pub fn cache_signals_router<C, S, A>(signals: C, sessions: S, administration: A) -> Router
where
    C: CacheSignalsOfTheDay + 'static,
    S: Sessions + 'static,
    A: InstallAdministration + 'static,
{
    Router::new()
        .route(CACHE_SIGNALS, get(read::<C, S, A>))
        .with_state(Arc::new(CacheSignalsApi {
            signals,
            sessions,
            administration,
        }))
}

#[cfg(test)]
mod tests {
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode};
    use serde_json::{Value, json};
    use tower::ServiceExt;
    use vauban_identity_contract::{Caller, IdentityError, PrincipalId, Sessions};

    use super::*;
    use crate::AdministrationUndecidable;

    const SESSION: &str = "vauban_session=a-live-session";

    struct Session;

    impl Sessions for Session {
        async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
            Ok((cookie_header == SESSION)
                .then(|| Caller::unscoped(PrincipalId::from_uuid(uuid::Uuid::from_u128(7)))))
        }
    }

    struct Administering(bool);

    impl InstallAdministration for Administering {
        async fn is_administering(&self, _: &Caller) -> Result<bool, AdministrationUndecidable> {
            Ok(self.0)
        }
    }

    /// The day's signals, or none when they cannot be read.
    struct Signalled(Option<CacheSignalsView>);

    impl CacheSignalsOfTheDay for Signalled {
        async fn signals(&self) -> Result<CacheSignalsView, CacheSignalsUnavailable> {
            self.0
                .ok_or_else(|| CacheSignalsUnavailable("the database is away".into()))
        }
    }

    fn signalled() -> Signalled {
        Signalled(Some(CacheSignalsView {
            hours: SIGNALLED_OVER_HOURS,
            hits: 120,
            evictions: 7,
            bypasses: 2,
        }))
    }

    async fn get(
        signals: Signalled,
        is_administering: bool,
        cookie: Option<&str>,
    ) -> (StatusCode, Value) {
        let app = cache_signals_router(signals, Session, Administering(is_administering));
        let mut request = Request::get(CACHE_SIGNALS);
        if let Some(cookie) = cookie {
            request = request.header("cookie", cookie);
        }
        let response = app
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    #[tokio::test]
    async fn counts_the_hits_evictions_and_bypasses_of_the_last_day_to_an_install_administrator() {
        let (status, body) = get(signalled(), true, Some(SESSION)).await;

        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body,
            json!({ "hours": 24, "hits": 120, "evictions": 7, "bypasses": 2 })
        );
    }

    #[tokio::test]
    async fn refuses_a_caller_who_does_not_administer_the_install() {
        let (status, body) = get(signalled(), false, Some(SESSION)).await;

        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["type"], "urn:vauban:problem:not-install-administrator");
    }

    #[tokio::test]
    async fn says_the_signals_cannot_be_read_for_now_when_they_cannot() {
        let (status, body) = get(Signalled(None), true, Some(SESSION)).await;

        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["type"], "urn:vauban:problem:cache-signals-unavailable");
    }

    #[tokio::test]
    async fn refuses_a_request_without_a_session() {
        let (status, _) = get(signalled(), true, None).await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}
