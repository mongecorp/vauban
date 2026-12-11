//! `/api/cache-signals`: what the read cache did over the last day, across every replica, for
//! whoever administers the install.

use axum::http::StatusCode;
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use vauban_storage::application::CacheSignals;
use vauban_storage::application::port::{CacheSignalActivity, CacheSignalsUnavailable};
use vauban_storage::infrastructure::http::{CACHE_SIGNALS, cache_signals_router};

use crate::operations_api_support::{Administering, SESSION, Session, get};

/// What every replica's read cache did since a day ago, or none when it cannot be read.
struct Signalled(Option<CacheSignals>);

impl CacheSignalActivity for Signalled {
    async fn signals_since(
        &self,
        since: OffsetDateTime,
    ) -> Result<CacheSignals, CacheSignalsUnavailable> {
        let a_day_ago = OffsetDateTime::now_utc() - Duration::hours(24);
        assert!((since - a_day_ago).abs() < Duration::minutes(1));
        self.0
            .ok_or_else(|| CacheSignalsUnavailable("the database is away".into()))
    }
}

fn signalled() -> Signalled {
    Signalled(Some(CacheSignals {
        hits: 120,
        evictions: 7,
        bypasses: 2,
    }))
}

async fn read(
    activity: Signalled,
    is_administering: bool,
    cookie: Option<&str>,
) -> (StatusCode, Value) {
    let app = cache_signals_router(activity, Session, Administering(is_administering));
    get(app, CACHE_SIGNALS, cookie).await
}

#[tokio::test]
async fn counts_the_hits_evictions_and_bypasses_of_the_last_day_to_an_install_administrator() {
    let (status, body) = read(signalled(), true, Some(SESSION)).await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        json!({ "hours": 24, "hits": 120, "evictions": 7, "bypasses": 2 })
    );
}

#[tokio::test]
async fn refuses_a_caller_who_does_not_administer_the_install() {
    let (status, body) = read(signalled(), false, Some(SESSION)).await;

    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["type"], "urn:vauban:problem:not-install-administrator");
}

#[tokio::test]
async fn says_the_signals_cannot_be_read_for_now_when_they_cannot() {
    let (status, body) = read(Signalled(None), true, Some(SESSION)).await;

    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["type"], "urn:vauban:problem:cache-signals-unavailable");
}

#[tokio::test]
async fn refuses_a_request_without_a_session() {
    let (status, _) = read(signalled(), true, None).await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
