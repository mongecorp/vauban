use std::sync::Mutex;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use time::macros::datetime;
use tower::ServiceExt;
use uuid::Uuid;
use vauban_identity_contract::{Caller, IdentityError, PrincipalId, Sessions};
use vauban_policy::application::port::{DenialAccess, DenialAccessError, Denials, DenialsError};
use vauban_policy::domain::Denial;
use vauban_policy::infrastructure::http::{DenialsApi, denials_router};

const SESSION: &str = "vauban_session=a-live-session";

fn kept() -> Denial {
    Denial {
        advisory: Some("CVE-2026-1234".to_owned()),
        component: Some("pkg:deb/debian/openssl@3.0.1".to_owned()),
        path: Some("/var/lib/dpkg/status".to_owned()),
        authority: Some(Uuid::from_u128(42)),
        ..Denial::mint(
            "no-critical".to_owned(),
            "alice".to_owned(),
            datetime!(2026-12-01 09:00 UTC),
        )
    }
}

struct Kept(Denial);

impl Denials for Kept {
    async fn find(&self, reference: &str) -> Result<Option<Denial>, DenialsError> {
        Ok((self.0.reference.as_str() == reference).then(|| self.0.clone()))
    }
}

/// Lets read whoever it is told to, and remembers who asked.
struct Readers {
    may_read: bool,
    asked_by: Mutex<Vec<PrincipalId>>,
}

impl DenialAccess for &'static Readers {
    async fn may_read(&self, caller: &Caller, _: Option<Uuid>) -> Result<bool, DenialAccessError> {
        self.asked_by
            .lock()
            .expect("the readers are not poisoned")
            .push(caller.principal());
        Ok(self.may_read)
    }
}

/// A live session names `alice` when the request carries [`SESSION`].
struct Session;

fn alice() -> PrincipalId {
    PrincipalId::from_uuid(Uuid::from_u128(7))
}

impl Sessions for Session {
    async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
        Ok((cookie_header == SESSION).then(|| Caller::unscoped(alice())))
    }
}

fn readers(may_read: bool) -> &'static Readers {
    Box::leak(Box::new(Readers {
        may_read,
        asked_by: Mutex::default(),
    }))
}

/// The status and JSON body `GET /api/denials/{reference}` answers.
async fn get(
    denial: Denial,
    access: &'static Readers,
    reference: &str,
    cookie: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    let router = denials_router(DenialsApi::new(Kept(denial), access, Session));
    let mut request = Request::get(format!("/api/denials/{reference}"));
    if let Some(cookie) = cookie {
        request = request.header("cookie", cookie);
    }
    let response = router
        .oneshot(request.body(Body::empty()).expect("a request"))
        .await
        .expect("a response");
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body");
    (status, serde_json::from_slice(&body).expect("a JSON body"))
}

#[tokio::test]
async fn a_denial_the_caller_may_not_read_answers_exactly_as_an_unknown_reference() {
    let denial = kept();
    let reference = denial.reference.as_str().to_owned();
    let unreadable = get(denial.clone(), readers(false), &reference, Some(SESSION)).await;
    let unknown = get(denial, readers(true), "dn_never_minted", Some(SESSION)).await;
    assert_eq!(
        (unreadable.0, &unreadable.1),
        (StatusCode::NOT_FOUND, &unknown.1)
    );
}

#[tokio::test]
async fn an_unknown_reference_answers_not_found() {
    let (status, _) = get(kept(), readers(true), "dn_never_minted", Some(SESSION)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_reader_gets_the_rule_the_finding_and_who_set_the_rule() {
    let denial = kept();
    let reference = denial.reference.as_str().to_owned();
    let (status, body) = get(denial, readers(true), &reference, Some(SESSION)).await;
    assert_eq!(
        (status, body),
        (
            StatusCode::OK,
            serde_json::json!({
                "reference": reference,
                "rule": "no-critical",
                "ruleAuthor": "alice",
                "ruleModifiedAt": "2026-12-01T09:00:00Z",
                "advisory": "CVE-2026-1234",
                "component": "pkg:deb/debian/openssl@3.0.1",
                "path": "/var/lib/dpkg/status",
                "links": { "self": { "method": "GET", "href": format!("/api/denials/{reference}") } },
            })
        )
    );
}

#[tokio::test]
async fn the_caller_is_who_the_session_names() {
    let denial = kept();
    let reference = denial.reference.as_str().to_owned();
    let access = readers(true);
    get(denial, access, &reference, Some(SESSION)).await;
    assert_eq!(
        *access
            .asked_by
            .lock()
            .expect("the readers are not poisoned"),
        vec![alice()]
    );
}

#[tokio::test]
async fn without_a_session_the_caller_is_anonymous() {
    let denial = kept();
    let reference = denial.reference.as_str().to_owned();
    let access = readers(true);
    get(denial, access, &reference, None).await;
    assert_eq!(
        *access
            .asked_by
            .lock()
            .expect("the readers are not poisoned"),
        vec![PrincipalId::ANONYMOUS]
    );
}

/// Denials that cannot be read at all.
struct Unreadable;

impl Denials for Unreadable {
    async fn find(&self, _: &str) -> Result<Option<Denial>, DenialsError> {
        Err(DenialsError::Unavailable("down".into()))
    }
}

#[tokio::test]
async fn denials_that_cannot_be_read_answer_service_unavailable() {
    let router = denials_router(DenialsApi::new(Unreadable, readers(true), Session));
    let response = router
        .oneshot(
            Request::get("/api/denials/dn_any")
                .body(Body::empty())
                .expect("a request"),
        )
        .await
        .expect("a response");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[test]
fn the_api_document_describes_the_denial_route() {
    let document = vauban_policy::infrastructure::http::openapi();
    assert!(
        document
            .paths
            .paths
            .contains_key("/api/denials/{reference}")
    );
}
