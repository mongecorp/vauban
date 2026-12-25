//! `/api/advisory-feeds`: which feeds the install syncs, how fresh each is, and the advisory set
//! verdicts are judged against.

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::macros::datetime;
use tower::ServiceExt;
use uuid::Uuid;
use vauban_identity_contract::{Caller, IdentityError, PrincipalId, Sessions};
use vauban_intel::application::port::{
    AdvisorySets, AdvisorySetsError, FeedRefresh, FeedsAccess, FeedsAccessError,
};
use vauban_intel::domain::Advisory;
use vauban_intel::infrastructure::http::{AdvisoryFeedsApi, advisory_feeds_router};

const SESSION: &str = "vauban_session=a-live-session";

/// Advisory set 7, committed at noon, after two feeds refreshed.
struct Synced;

impl AdvisorySets for Synced {
    async fn current(&self) -> Result<i64, AdvisorySetsError> {
        Ok(7)
    }
    async fn open(&self) -> Result<i64, AdvisorySetsError> {
        panic!("reading the feeds opens no set")
    }
    async fn record(&self, _: i64, _: &str, _: &[Advisory]) -> Result<(), AdvisorySetsError> {
        panic!("reading the feeds records nothing")
    }
    async fn commit(&self, _: i64) -> Result<i64, AdvisorySetsError> {
        panic!("reading the feeds commits nothing")
    }
    async fn sync_only(&self, _: &[String]) -> Result<(), AdvisorySetsError> {
        panic!("reading the feeds takes none off the list")
    }
    async fn refreshed(&self, _: &str, _: OffsetDateTime) -> Result<(), AdvisorySetsError> {
        panic!("reading the feeds refreshes nothing")
    }
    async fn last_refreshed(&self, _: &str) -> Result<Option<OffsetDateTime>, AdvisorySetsError> {
        Ok(None)
    }
    async fn least_recent_refresh(&self) -> Result<Option<OffsetDateTime>, AdvisorySetsError> {
        Ok(None)
    }
    async fn refreshes(&self) -> Result<Vec<FeedRefresh>, AdvisorySetsError> {
        Ok(vec![
            FeedRefresh {
                feed: "Debian".to_owned(),
                last_refreshed_at: datetime!(2026-12-07 11:30 UTC),
            },
            FeedRefresh {
                feed: "npm".to_owned(),
                last_refreshed_at: datetime!(2026-12-07 11:45 UTC),
            },
        ])
    }
    async fn current_committed_at(&self) -> Result<Option<OffsetDateTime>, AdvisorySetsError> {
        Ok(Some(datetime!(2026-12-07 12:00 UTC)))
    }
}

/// Lets read the feeds whoever it is told to.
struct Administering(bool);

impl FeedsAccess for Administering {
    async fn may_read(&self, _: &Caller) -> Result<bool, FeedsAccessError> {
        Ok(self.0)
    }
}

/// A live session names someone when the request carries [`SESSION`].
struct Session;

impl Sessions for Session {
    async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
        Ok((cookie_header == SESSION)
            .then(|| Caller::unscoped(PrincipalId::from_uuid(Uuid::from_u128(7)))))
    }
}

/// The status and JSON body `GET /api/advisory-feeds` answers.
async fn get(may_read: bool, cookie: Option<&str>) -> (StatusCode, Value) {
    let app = advisory_feeds_router(AdvisoryFeedsApi::new(
        Synced,
        Administering(may_read),
        Session,
    ));
    let mut request = Request::get("/api/advisory-feeds");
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
async fn names_each_feed_with_when_it_last_refreshed() {
    let (status, body) = get(true, Some(SESSION)).await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["feeds"],
        json!([
            { "name": "Debian", "lastRefreshedAt": "2026-12-07T11:30:00Z" },
            { "name": "npm", "lastRefreshedAt": "2026-12-07T11:45:00Z" },
        ])
    );
}

#[tokio::test]
async fn names_the_advisory_set_verdicts_are_judged_against() {
    let (_, body) = get(true, Some(SESSION)).await;

    assert_eq!(
        body["advisorySet"],
        json!({ "version": 7, "committedAt": "2026-12-07T12:00:00Z" })
    );
}

#[tokio::test]
async fn refuses_a_caller_who_does_not_administer_the_install() {
    let (status, body) = get(false, Some(SESSION)).await;

    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["type"], "urn:vauban:problem:not-install-administrator");
}

#[tokio::test]
async fn refuses_a_request_without_a_session() {
    let (status, _) = get(true, None).await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
