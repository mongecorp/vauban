//! `/api/advisories/{id}/affected`: what an advisory affects across the install, in three groups,
//! the affected listed a page at a time.

use std::sync::{Arc, Mutex};

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vauban_identity_contract::{Caller, IdentityError, PrincipalId, Sessions};
use vauban_intel::application::port::{AdvisoryReference, ResolvedAdvisory};
use vauban_intel::application::{
    AffectedAnswer, AffectedArtefact, AffectedByError, AffectedCursor, AffectedGroup, FindAffected,
};
use vauban_intel::infrastructure::http::{AffectedApi, affected_router};

const SESSION: &str = "vauban_session=a-live-session";
const ADDRESS: &str = "/api/advisories/CVE-2026-1234/affected";
const RELEASED: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000001";
const HELD: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000002";

/// A live session names someone when the request carries [`SESSION`].
struct Session;

impl Sessions for Session {
    async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
        Ok((cookie_header == SESSION)
            .then(|| Caller::unscoped(PrincipalId::from_uuid(Uuid::from_u128(7)))))
    }
}

fn ghsa() -> AdvisoryReference {
    AdvisoryReference {
        feed: "GHSA".to_owned(),
        id: "GHSA-7fh5-64p2-3v2j".to_owned(),
    }
}

fn affected(digest: &str, repository: &str, is_released: bool) -> AffectedArtefact {
    AffectedArtefact {
        digest: digest.to_owned(),
        repositories: vec![repository.to_owned()],
        is_released,
        advisories: vec![ghsa()],
    }
}

/// One released artefact affected, one undetermined, one unaffected; more affected follow.
fn one_of_each() -> Option<AffectedAnswer> {
    Some(AffectedAnswer {
        advisories: vec![ResolvedAdvisory {
            advisory: ghsa(),
            is_withdrawn: false,
        }],
        affected: AffectedGroup {
            count: 2,
            artefacts: vec![affected(RELEASED, "released/app", true)],
            next: Some(AffectedCursor {
                is_released: true,
                digest: RELEASED.to_owned(),
            }),
        },
        undetermined: 1,
        unaffected: 1,
    })
}

/// Answers what it is given, or refuses the caller; remembers the cursor it was asked after.
#[derive(Clone)]
struct Answering {
    answer: Option<AffectedAnswer>,
    may_ask: bool,
    asked_after: Arc<Mutex<Option<AffectedCursor>>>,
}

impl Answering {
    fn with(answer: Option<AffectedAnswer>) -> Self {
        Self {
            answer,
            may_ask: true,
            asked_after: Arc::default(),
        }
    }

    fn refusing() -> Self {
        Self {
            may_ask: false,
            ..Self::with(one_of_each())
        }
    }
}

impl FindAffected for Answering {
    async fn answer(
        &self,
        _: &Caller,
        _: &str,
        after: Option<&AffectedCursor>,
    ) -> Result<Option<AffectedAnswer>, AffectedByError> {
        if !self.may_ask {
            return Err(AffectedByError::NotAdministrator);
        }
        *self.asked_after.lock().unwrap() = after.cloned();
        Ok(self.answer.clone())
    }
}

async fn get_at(answering: Answering, uri: &str, cookie: Option<&str>) -> (StatusCode, Value) {
    let app = affected_router(AffectedApi::new(answering, Session));
    let mut request = Request::get(uri);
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

async fn get(answering: Answering) -> (StatusCode, Value) {
    get_at(answering, ADDRESS, Some(SESSION)).await
}

#[tokio::test]
async fn answers_how_many_artefacts_are_affected_undetermined_and_unaffected() {
    let (status, body) = get(Answering::with(one_of_each())).await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (
            &body["affected"]["count"],
            &body["undetermined"]["count"],
            &body["unaffected"]["count"]
        ),
        (&json!(2), &json!(1), &json!(1))
    );
}

#[tokio::test]
async fn names_each_record_the_id_resolves_to_and_whether_it_was_withdrawn() {
    let (_, body) = get(Answering::with(one_of_each())).await;

    assert_eq!(
        body["advisories"],
        json!([{ "feed": "GHSA", "id": "GHSA-7fh5-64p2-3v2j", "isWithdrawn": false }])
    );
}

#[tokio::test]
async fn lists_each_affected_artefact_with_its_repositories_and_the_records_found_in_it() {
    let (_, body) = get(Answering::with(one_of_each())).await;

    assert_eq!(
        body["affected"]["artefacts"],
        json!([{
            "digest": RELEASED,
            "repositories": ["released/app"],
            "isReleased": true,
            "advisories": [{ "feed": "GHSA", "id": "GHSA-7fh5-64p2-3v2j" }],
        }])
    );
}

#[tokio::test]
async fn leads_to_the_next_page_of_affected_artefacts() {
    let (_, body) = get(Answering::with(one_of_each())).await;

    assert_eq!(
        body["affected"]["links"]["next"],
        json!({ "method": "GET", "href": format!("{ADDRESS}?after=released:{RELEASED}") })
    );
}

#[tokio::test]
async fn reads_the_page_after_the_artefact_the_link_names() {
    let answering = Answering::with(one_of_each());

    get_at(
        answering.clone(),
        &format!("{ADDRESS}?after=held:{HELD}"),
        Some(SESSION),
    )
    .await;

    assert_eq!(
        *answering.asked_after.lock().unwrap(),
        Some(AffectedCursor {
            is_released: false,
            digest: HELD.to_owned(),
        })
    );
}

#[tokio::test]
async fn refuses_a_page_after_a_cursor_it_never_offered() {
    let (status, body) = get_at(
        Answering::with(one_of_each()),
        &format!("{ADDRESS}?after=somewhere"),
        Some(SESSION),
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["type"], "urn:vauban:problem:cursor-malformed");
}

#[tokio::test]
async fn answers_an_id_no_feed_knows_with_no_record_and_nothing_counted() {
    let (status, body) = get(Answering::with(None)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({
            "advisories": [],
            "affected": { "count": 0, "artefacts": [], "links": {} },
            "undetermined": { "count": 0 },
            "unaffected": { "count": 0 },
        })
    );
}

#[tokio::test]
async fn refuses_a_caller_who_does_not_administer_the_install() {
    let (status, body) = get(Answering::refusing()).await;

    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["type"], "urn:vauban:problem:not-install-administrator");
}

#[tokio::test]
async fn refuses_a_request_without_a_session() {
    let (status, _) = get_at(Answering::with(one_of_each()), ADDRESS, None).await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
