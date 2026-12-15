//! `POST /api/policy-previews`: what a draft policy, sent as text, would refuse across every
//! declared repository — one preview at a time, within a time bound, and never kept.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use time::OffsetDateTime;
use time::macros::datetime;
use tokio::sync::Notify;
use tower::ServiceExt;
use uuid::Uuid;
use vauban_identity_contract::{Caller, IdentityError, PrincipalId, PrincipalNames, Sessions};
use vauban_policy::application::port::PreviewDraft;
use vauban_policy::application::{DraftImpact, DraftPreviewError, RepositoryCount};
use vauban_policy::domain::{AuthoredRule, InvalidPolicy, Rule};
use vauban_policy::infrastructure::http::{
    POLICY_PREVIEWS, PolicyPreviewsApi, policy_previews_router,
};
use vauban_policy_contract::{Impact, PreviewUnavailable, RuleCount};

const SESSION: &str = "vauban_session=a-live-session";
const DRAFT: &str = "[[rules]]\nid = \"worst-findings\"\n";
const TIME_BOUND: Duration = Duration::from_millis(200);

fn alice() -> PrincipalId {
    PrincipalId::from_uuid(Uuid::from_u128(7))
}

fn impact() -> DraftImpact {
    DraftImpact {
        impact: Impact {
            advisory_set: 12,
            judged: 5,
            refused: 3,
            refused_by_rule: vec![RuleCount {
                rule: "worst-findings".to_owned(),
                artefacts: 3,
            }],
            served_unevaluated: 1,
            pulled_recently: None,
            released: 2,
            neither: 1,
        },
        refused_by_repository: vec![RepositoryCount {
            repository: "remote/hub".to_owned(),
            artefacts: 3,
        }],
        rules: vec![AuthoredRule {
            id: "worst-findings".to_owned(),
            author: alice().as_uuid().to_string(),
            modified_at: datetime!(2026-12-02 09:00 UTC),
            disabled_for: vec![],
            rule: Rule::SignatureRequired,
        }],
    }
}

/// What the preview answers, remembering the draft and who asked.
enum Answer {
    Impact,
    Refused,
    Invalid,
    Unavailable,
    /// Answers, but only after ten time bounds.
    Late,
    /// Answers once released, telling when it has started.
    Held(Arc<Notify>, Arc<Notify>),
}

struct Preview {
    answer: Answer,
    asked: Mutex<Vec<(PrincipalId, String)>>,
}

impl Preview {
    fn answering(answer: Answer) -> Self {
        Self {
            answer,
            asked: Mutex::new(Vec::new()),
        }
    }
}

/// The preview as the route holds it, while the test keeps its own handle.
struct Handle(Arc<Preview>);

impl PreviewDraft for Handle {
    async fn of(
        &self,
        caller: &Caller,
        draft: &str,
        _: OffsetDateTime,
    ) -> Result<DraftImpact, DraftPreviewError> {
        let preview = &self.0;
        preview
            .asked
            .lock()
            .expect("unpoisoned")
            .push((caller.principal(), draft.to_owned()));
        match &preview.answer {
            Answer::Impact => Ok(impact()),
            Answer::Refused => Err(DraftPreviewError::Refused),
            Answer::Invalid => Err(InvalidPolicy::Unreadable("line 1".to_owned()).into()),
            Answer::Unavailable => Err(PreviewUnavailable("the holdings are down".into()).into()),
            Answer::Late => {
                tokio::time::sleep(TIME_BOUND * 10).await;
                Ok(impact())
            }
            Answer::Held(started, released) => {
                started.notify_one();
                released.notified().await;
                Ok(impact())
            }
        }
    }
}

/// Alice's session; any other cookie is nobody, and none at all cannot be told.
struct Session;

impl Sessions for Session {
    async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
        if cookie_header == "vauban_session=undecidable" {
            return Err(IdentityError::Unavailable("sessions are down".into()));
        }
        Ok((cookie_header == SESSION).then(|| Caller::unscoped(alice())))
    }
}

/// The principals the install holds: alice alone.
struct Directory;

impl PrincipalNames for Directory {
    async fn names(
        &self,
        principals: &[PrincipalId],
    ) -> Result<HashMap<PrincipalId, String>, IdentityError> {
        Ok(principals
            .iter()
            .filter(|principal| **principal == alice())
            .map(|principal| (*principal, "alice".to_owned()))
            .collect())
    }
}

fn router(preview: &Arc<Preview>) -> Router {
    policy_previews_router(PolicyPreviewsApi::new(
        Handle(Arc::clone(preview)),
        Session,
        Directory,
        TIME_BOUND,
    ))
}

fn posted(cookie: &str, draft: impl Into<Body>) -> Request<Body> {
    Request::post(POLICY_PREVIEWS)
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "text/plain")
        .body(draft.into())
        .expect("a request")
}

async fn answered(router: Router, request: Request<Body>) -> (StatusCode, serde_json::Value) {
    let response = router.oneshot(request).await.expect("an answer");
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body");
    (status, serde_json::from_slice(&body).unwrap_or_default())
}

async fn previewed(answer: Answer) -> (StatusCode, serde_json::Value) {
    let preview = Arc::new(Preview::answering(answer));
    answered(router(&preview), posted(SESSION, DRAFT)).await
}

#[tokio::test]
async fn a_preview_answers_what_the_draft_would_refuse() {
    let (status, body) = previewed(Answer::Impact).await;

    assert_eq!(
        (status, body),
        (
            StatusCode::OK,
            serde_json::json!({
                "advisorySet": 12,
                "judged": 5,
                "refused": 3,
                "refusedByRule": [{ "rule": "worst-findings", "artefacts": 3 }],
                "servedUnevaluated": 1,
                "pulledRecently": null,
                "released": 2,
                "neither": 1,
                "refusedByRepository": [{ "repository": "remote/hub", "artefacts": 3 }],
                "rules": [{
                    "id": "worst-findings",
                    "kind": "signature_required",
                    "parameters": [],
                    "author": alice().as_uuid().to_string(),
                    "authorName": "alice",
                    "modifiedAt": "2026-12-02T09:00:00Z",
                    "disabledFor": [],
                }],
            })
        )
    );
}

#[tokio::test]
async fn the_body_is_previewed_as_the_draft_for_the_session_s_caller() {
    let preview = Arc::new(Preview::answering(Answer::Impact));
    answered(router(&preview), posted(SESSION, DRAFT)).await;

    assert_eq!(
        *preview.asked.lock().expect("unpoisoned"),
        vec![(alice(), DRAFT.to_owned())]
    );
}

#[tokio::test]
async fn a_caller_who_may_not_set_policy_is_forbidden() {
    let (status, body) = previewed(Answer::Refused).await;

    assert_eq!(
        (status, body["type"].as_str()),
        (
            StatusCode::FORBIDDEN,
            Some("urn:vauban:problem:policy-change-forbidden")
        )
    );
}

#[tokio::test]
async fn an_unreadable_draft_is_unprocessable() {
    let (status, body) = previewed(Answer::Invalid).await;

    assert_eq!(
        (status, body["type"].as_str()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("urn:vauban:problem:policy-unreadable")
        )
    );
}

#[tokio::test]
async fn a_preview_that_cannot_be_read_is_unavailable() {
    let (status, body) = previewed(Answer::Unavailable).await;

    assert_eq!(
        (status, body["type"].as_str()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("urn:vauban:problem:policy-preview-unavailable")
        )
    );
}

#[tokio::test]
async fn a_preview_is_unavailable_when_the_caller_cannot_be_told() {
    let preview = Arc::new(Preview::answering(Answer::Impact));
    let (status, _) = answered(
        router(&preview),
        posted("vauban_session=undecidable", DRAFT),
    )
    .await;

    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn a_draft_larger_than_any_policy_is_too_large_and_not_previewed() {
    let preview = Arc::new(Preview::answering(Answer::Impact));
    let (status, _) = answered(router(&preview), posted(SESSION, "#".repeat(1024 * 1024))).await;

    assert_eq!(
        (status, preview.asked.lock().expect("unpoisoned").len()),
        (StatusCode::PAYLOAD_TOO_LARGE, 0)
    );
}

#[tokio::test]
async fn a_preview_that_outlasts_its_time_bound_is_abandoned_as_unavailable() {
    let (status, body) = previewed(Answer::Late).await;

    assert_eq!(
        (status, body["type"].as_str()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("urn:vauban:problem:policy-preview-too-long")
        )
    );
}

#[tokio::test]
async fn a_preview_asked_while_another_runs_is_turned_away_with_when_to_retry() {
    let (started, released) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let preview = Arc::new(Preview::answering(Answer::Held(
        Arc::clone(&started),
        Arc::clone(&released),
    )));
    let router = router(&preview);
    let running = tokio::spawn(router.clone().oneshot(posted(SESSION, DRAFT)));
    started.notified().await;

    let response = router
        .oneshot(posted(SESSION, DRAFT))
        .await
        .expect("an answer");
    released.notify_one();
    running
        .await
        .expect("the first preview ends")
        .expect("an answer");

    assert_eq!(
        (
            response.status(),
            response.headers().get(header::RETRY_AFTER).cloned()
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some(header::HeaderValue::from_static("1"))
        )
    );
}

#[tokio::test]
async fn a_preview_asked_once_another_has_ended_is_answered() {
    let preview = Arc::new(Preview::answering(Answer::Impact));
    let router = router(&preview);
    answered(router.clone(), posted(SESSION, DRAFT)).await;

    let (status, _) = answered(router, posted(SESSION, DRAFT)).await;

    assert_eq!(status, StatusCode::OK);
}
