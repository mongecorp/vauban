//! `/api/advisories/{id}/affected`: what an advisory affects across the install, in three groups.

use crate::affected_by::{Administering, Affected, Complete, Held, Known};

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vauban_identity_contract::{Caller, IdentityError, PrincipalId, Sessions};
use vauban_intel::application::AffectedBy;
use vauban_intel::infrastructure::http::{AffectedApi, affected_router};

const SESSION: &str = "vauban_session=a-live-session";

/// A live session names someone when the request carries [`SESSION`].
struct Session;

impl Sessions for Session {
    async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
        Ok((cookie_header == SESSION)
            .then(|| Caller::unscoped(PrincipalId::from_uuid(Uuid::from_u128(7)))))
    }
}

type Api = AffectedApi<AffectedBy<Administering, Known, Affected, Complete, Held>, Session>;

/// Three artefacts held: one affected, one of complete composition, one not yet analysed.
fn three_held(may_ask: bool, is_known: bool) -> Api {
    AffectedApi::new(
        AffectedBy::new(
            Administering(may_ask),
            Known(is_known),
            Affected(vec!["affected"]),
            Complete(vec!["affected", "clean"]),
            Held(3, vec![]),
        ),
        Session,
    )
}

async fn get(api: Api, cookie: Option<&str>) -> (StatusCode, Value) {
    let app = affected_router(api);
    let mut request = Request::get("/api/advisories/CVE-2026-1234/affected");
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
async fn answers_how_many_artefacts_are_affected_undetermined_and_unaffected() {
    let (status, body) = get(three_held(true, true), Some(SESSION)).await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (
            &body["affected"]["count"],
            &body["undetermined"]["count"],
            &body["unaffected"]["count"]
        ),
        (&json!(1), &json!(1), &json!(1))
    );
}

#[tokio::test]
async fn names_each_record_the_id_resolves_to_and_whether_it_was_withdrawn() {
    let (_, body) = get(three_held(true, true), Some(SESSION)).await;

    assert_eq!(
        body["advisories"],
        json!([{ "feed": "GHSA", "id": "GHSA-7fh5-64p2-3v2j", "isWithdrawn": false }])
    );
}

#[tokio::test]
async fn answers_an_id_no_feed_knows_with_no_record_and_nothing_counted() {
    let (status, body) = get(three_held(true, false), Some(SESSION)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({
            "advisories": [],
            "affected": { "count": 0 },
            "undetermined": { "count": 0 },
            "unaffected": { "count": 0 },
        })
    );
}

#[tokio::test]
async fn refuses_a_caller_who_does_not_administer_the_install() {
    let (status, body) = get(three_held(false, true), Some(SESSION)).await;

    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["type"], "urn:vauban:problem:not-install-administrator");
}

#[tokio::test]
async fn refuses_a_request_without_a_session() {
    let (status, _) = get(three_held(true, true), None).await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
