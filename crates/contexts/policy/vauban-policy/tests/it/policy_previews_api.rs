//! `/api/policy-previews`: a draft policy, sent as text, starts a preview of what it would refuse
//! across every declared repository; the preview's own address answers what is counted so far.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;
use uuid::Uuid;
use vauban_identity_contract::{Caller, IdentityError, PrincipalId, PrincipalNames, Sessions};
use vauban_policy::application::port::{
    PreviewDraft, ReachedRepositories, RepositoryNames, RepositoryNamesError, WaiverAccess,
    WaiverAccessError,
};
use vauban_policy::application::{DraftImpact, DraftPreviewError, PreviewCount, PreviewProgress};
use vauban_policy::domain::{AuthoredRule, InvalidPolicy, Rule};
use vauban_policy::infrastructure::http::{
    POLICY_PREVIEWS, PolicyPreviewsApi, policy_previews_router,
};
use vauban_policy_contract::PreviewUnavailable;

const SESSION: &str = "vauban_session=a-live-session";
const BOBS_SESSION: &str = "vauban_session=bob";
const HUB: Uuid = Uuid::from_u128(6);
const RELEASED: Uuid = Uuid::from_u128(5);
const DRAFT: &str = "[[rules]]\nid = \"worst-findings\"\n";
const PREVIEW: Uuid = Uuid::from_u128(0x0193_0000_0000_7000_8000_0000_0000_0001);

fn alice() -> PrincipalId {
    PrincipalId::from_uuid(Uuid::from_u128(7))
}

fn bob() -> PrincipalId {
    PrincipalId::from_uuid(Uuid::from_u128(8))
}

fn impact() -> DraftImpact {
    DraftImpact {
        preview: PreviewProgress {
            id: PREVIEW,
            draft: DRAFT.to_owned(),
            author: "alice".to_owned(),
            started_at: datetime!(2026-12-02 09:00 UTC),
            progressed_at: OffsetDateTime::now_utc(),
            advisory_set: 12,
            counted: PreviewCount {
                judged: 5,
                refused: 3,
                refused_by_rule: BTreeMap::from([("worst-findings".to_owned(), 3)]),
                refused_by_repository: BTreeMap::from([
                    ("released".to_owned(), 1),
                    ("remote/hub".to_owned(), 2),
                ]),
                served_unevaluated: 1,
                pulled_recently: None,
                released: 2,
                neither: 1,
            },
            after: None,
            is_complete: false,
            is_superseded: false,
        },
        rules: vec![AuthoredRule {
            id: "worst-findings".to_owned(),
            author: alice().as_uuid().to_string(),
            modified_at: datetime!(2026-12-02 09:00 UTC),
            disabled_for: vec!["relased".to_owned(), "released".to_owned()],
            rule: Rule::SignatureRequired,
        }],
    }
}

/// What the previews answer.
enum Answer {
    Impact,
    Stalled,
    Unknown,
    Refused,
    Invalid,
    Unavailable,
    /// Refusing in this many repositories, `team/app-0` onwards.
    RefusingIn(usize),
    /// Of a draft that holds a comment.
    Commented,
}

/// Answers as the test says, remembering each draft started and each preview read.
struct Previews {
    answer: Answer,
    started: Mutex<Vec<(PrincipalId, String)>>,
    read: Mutex<Vec<Uuid>>,
}

fn answering(answer: Answer) -> Previews {
    Previews {
        answer,
        started: Mutex::new(Vec::new()),
        read: Mutex::new(Vec::new()),
    }
}

impl Previews {
    fn answer(&self) -> Result<Option<DraftImpact>, DraftPreviewError> {
        match self.answer {
            Answer::Impact => Ok(Some(impact())),
            Answer::Stalled => {
                let mut stalled = impact();
                stalled.preview.progressed_at -= Duration::minutes(2);
                Ok(Some(stalled))
            }
            Answer::Unknown => Ok(None),
            Answer::Refused => Err(DraftPreviewError::Refused),
            Answer::Invalid => Err(InvalidPolicy::Unreadable("line 1".to_owned()).into()),
            Answer::Unavailable => Err(PreviewUnavailable("the previews are down".into()).into()),
            Answer::RefusingIn(repositories) => {
                let mut refusing = impact();
                refusing.preview.counted.refused_by_repository = (0..repositories)
                    .map(|at| (format!("team/app-{at}"), 1))
                    .collect();
                Ok(Some(refusing))
            }
            Answer::Commented => {
                let mut commented = impact();
                commented.preview.draft = format!("# why the rule is here\n{DRAFT}");
                Ok(Some(commented))
            }
        }
    }
}

impl PreviewDraft for &'static Previews {
    async fn start(
        &self,
        caller: &Caller,
        draft: &str,
        _: OffsetDateTime,
    ) -> Result<DraftImpact, DraftPreviewError> {
        self.started
            .lock()
            .expect("unpoisoned")
            .push((caller.principal(), draft.to_owned()));
        self.answer()
            .map(|impact| impact.expect("a started preview is known"))
    }

    async fn read(&self, _: &Caller, id: Uuid) -> Result<Option<DraftImpact>, DraftPreviewError> {
        self.read.lock().expect("unpoisoned").push(id);
        self.answer()
    }
}

/// Alice's session; any other cookie is nobody, and none at all cannot be told.
struct Session;

impl Sessions for Session {
    async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
        if cookie_header == "vauban_session=undecidable" {
            return Err(IdentityError::Unavailable("sessions are down".into()));
        }
        if cookie_header == BOBS_SESSION {
            return Ok(Some(Caller::unscoped(bob())));
        }
        Ok((cookie_header == SESSION).then(|| Caller::unscoped(alice())))
    }
}

fn previews(answer: Answer) -> &'static Previews {
    Box::leak(Box::new(answering(answer)))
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

/// The declared repositories, `released` and `remote/hub`; and how many times they are read.
#[derive(Clone, Default)]
struct Released {
    reads: Arc<AtomicUsize>,
}

impl ReachedRepositories for Released {
    async fn authority_of(&self, name: &str) -> Result<Option<Uuid>, RepositoryNamesError> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        Ok(match name {
            "released" => Some(RELEASED),
            "remote/hub" => Some(HUB),
            _ => None,
        })
    }
}

impl RepositoryNames for Released {
    async fn declared(&self) -> Result<Vec<(Uuid, String)>, RepositoryNamesError> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        Ok(vec![
            (RELEASED, "released".to_owned()),
            (HUB, "remote/hub".to_owned()),
        ])
    }
}

/// What alice may read, of the declared repositories; bob reads `released` alone.
struct Reading(&'static [Uuid]);

impl WaiverAccess for Reading {
    async fn may_read(&self, _: &Caller, _: Uuid) -> Result<bool, WaiverAccessError> {
        unreachable!("a preview asks what is readable at once")
    }

    async fn may_waive(&self, _: &Caller, _: Uuid) -> Result<bool, WaiverAccessError> {
        unreachable!("a preview waives nothing")
    }

    async fn waivable(&self, _: &Caller) -> Result<Vec<Uuid>, WaiverAccessError> {
        unreachable!("a preview waives nothing")
    }

    async fn readable_among(
        &self,
        caller: &Caller,
        authorities: &[Uuid],
    ) -> Result<HashSet<Uuid>, WaiverAccessError> {
        let readable: &[Uuid] = if caller.principal() == bob() {
            &[RELEASED]
        } else {
            self.0
        };
        Ok(authorities
            .iter()
            .copied()
            .filter(|authority| readable.contains(authority))
            .collect())
    }

    async fn waivable_among(
        &self,
        _: &Caller,
        _: &[Uuid],
    ) -> Result<HashSet<Uuid>, WaiverAccessError> {
        unreachable!("a preview waives nothing")
    }
}

fn router(previews: &'static Previews) -> Router {
    reading(previews, &[RELEASED, HUB])
}

fn reading(previews: &'static Previews, readable: &'static [Uuid]) -> Router {
    reading_through(previews, readable, Released::default())
}

fn reading_through(
    previews: &'static Previews,
    readable: &'static [Uuid],
    repositories: Released,
) -> Router {
    policy_previews_router(PolicyPreviewsApi::new(
        previews,
        Session,
        Directory,
        repositories,
        Reading(readable),
    ))
}

fn posted(cookie: &str, draft: impl Into<Body>) -> Request<Body> {
    Request::post(POLICY_PREVIEWS)
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "text/plain")
        .body(draft.into())
        .expect("a request")
}

fn read_at(address: &str) -> Request<Body> {
    Request::get(address)
        .header(header::COOKIE, SESSION)
        .body(Body::empty())
        .expect("a request")
}

fn address() -> String {
    format!("{POLICY_PREVIEWS}/{PREVIEW}")
}

async fn answered(
    router: Router,
    request: Request<Body>,
) -> (StatusCode, Option<String>, serde_json::Value) {
    let response = router.oneshot(request).await.expect("an answer");
    let status = response.status();
    let location = response
        .headers()
        .get(header::LOCATION)
        .map(|location| location.to_str().expect("text").to_owned());
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body");
    (
        status,
        location,
        serde_json::from_slice(&body).unwrap_or_default(),
    )
}

async fn started(answer: Answer) -> (StatusCode, Option<String>, serde_json::Value) {
    answered(router(previews(answer)), posted(SESSION, DRAFT)).await
}

async fn read(answer: Answer) -> (StatusCode, serde_json::Value) {
    let (status, _, body) = answered(router(previews(answer)), read_at(&address())).await;
    (status, body)
}

fn representation() -> serde_json::Value {
    serde_json::json!({
        "advisorySet": 12,
        "judged": 5,
        "refused": 3,
        "refusedByRule": [{ "rule": "worst-findings", "artefacts": 3 }],
        "servedUnevaluated": 1,
        "pulledRecently": null,
        "released": 2,
        "neither": 1,
        "refusedByRepository": [
            { "repository": "released", "artefacts": 1 },
            { "repository": "remote/hub", "artefacts": 2 },
        ],
        "rules": [{
            "id": "worst-findings",
            "kind": "signature_required",
            "parameters": [],
            "authorName": "alice",
            "modifiedAt": "2026-12-02T09:00:00Z",
            "disabledFor": ["relased", "released"],
        }],
        "undeclaredRepositories": ["relased"],
        "isComplete": false,
        "isSuperseded": false,
        "isStalled": false,
        "holdsComments": false,
        "links": { "self": { "method": "GET", "href": address() } },
    })
}

#[tokio::test]
async fn a_preview_says_its_draft_holds_comments_the_policy_will_not_keep() {
    let (status, body) = read(Answer::Commented).await;

    assert_eq!(
        (status, &body["holdsComments"]),
        (StatusCode::OK, &serde_json::json!(true))
    );
}

#[tokio::test]
async fn a_draft_starts_a_preview_found_at_its_own_address() {
    let (status, location, body) = started(Answer::Impact).await;

    assert_eq!(
        (status, location, body),
        (StatusCode::ACCEPTED, Some(address()), representation())
    );
}

#[tokio::test]
async fn the_body_is_previewed_as_the_draft_for_the_session_s_caller() {
    let previews = previews(Answer::Impact);
    answered(router(previews), posted(SESSION, DRAFT)).await;

    assert_eq!(
        *previews.started.lock().expect("unpoisoned"),
        vec![(alice(), DRAFT.to_owned())]
    );
}

#[tokio::test]
async fn a_preview_s_address_answers_what_it_counted_so_far() {
    let (status, body) = read(Answer::Impact).await;

    assert_eq!((status, body), (StatusCode::OK, representation()));
}

#[tokio::test]
async fn a_preview_that_has_not_advanced_for_a_minute_reads_as_stalled() {
    let (status, body) = read(Answer::Stalled).await;

    assert_eq!(
        (status, &body["isStalled"]),
        (StatusCode::OK, &serde_json::json!(true))
    );
}

#[tokio::test]
async fn the_preview_read_is_the_one_its_address_names() {
    let previews = previews(Answer::Impact);
    answered(router(previews), read_at(&address())).await;

    assert_eq!(*previews.read.lock().expect("unpoisoned"), vec![PREVIEW]);
}

#[tokio::test]
async fn a_preview_never_started_is_not_found() {
    let (status, _) = read(Answer::Unknown).await;

    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_address_that_names_no_preview_is_not_found() {
    let (status, _, _) = answered(
        router(previews(Answer::Impact)),
        read_at(&format!("{POLICY_PREVIEWS}/not-a-preview")),
    )
    .await;

    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_caller_who_may_not_set_policy_is_forbidden_a_preview() {
    let (status, _, body) = started(Answer::Refused).await;

    assert_eq!(
        (status, body["type"].as_str()),
        (
            StatusCode::FORBIDDEN,
            Some("urn:vauban:problem:policy-change-forbidden")
        )
    );
}

#[tokio::test]
async fn a_caller_who_may_not_set_policy_is_forbidden_reading_one() {
    let (status, body) = read(Answer::Refused).await;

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
    let (status, _, body) = started(Answer::Invalid).await;

    assert_eq!(
        (status, body["type"].as_str()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("urn:vauban:problem:policy-unreadable")
        )
    );
}

#[tokio::test]
async fn a_preview_that_cannot_be_started_is_unavailable() {
    let (status, _, body) = started(Answer::Unavailable).await;

    assert_eq!(
        (status, body["type"].as_str()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("urn:vauban:problem:policy-preview-unavailable")
        )
    );
}

#[tokio::test]
async fn a_preview_that_cannot_be_read_is_unavailable() {
    let (status, body) = read(Answer::Unavailable).await;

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
    let (status, _, _) = answered(
        router(previews(Answer::Impact)),
        posted("vauban_session=undecidable", DRAFT),
    )
    .await;

    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn a_draft_larger_than_any_policy_is_too_large_and_not_previewed() {
    let previews = previews(Answer::Impact);
    let (status, _, _) = answered(router(previews), posted(SESSION, "#".repeat(1024 * 1024))).await;

    assert_eq!(
        (status, previews.started.lock().expect("unpoisoned").len()),
        (StatusCode::PAYLOAD_TOO_LARGE, 0)
    );
}

/// What a preview answers whoever `cookie` names, reading `readable` of the repositories.
async fn read_by(cookie: &str, readable: &'static [Uuid]) -> serde_json::Value {
    let request = Request::get(address())
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .expect("a request");
    answered(reading(previews(Answer::Impact), readable), request)
        .await
        .2
}

#[tokio::test]
async fn a_preview_names_the_repositories_its_reader_may_read_and_counts_the_others() {
    let preview = read_by(SESSION, &[HUB]).await;

    assert_eq!(
        (
            &preview["refusedByRepository"],
            &preview["refusedElsewhere"]
        ),
        (
            &serde_json::json!([{ "repository": "remote/hub", "artefacts": 2 }]),
            &serde_json::json!({ "repositories": 1, "artefacts": 1 })
        )
    );
}

#[tokio::test]
async fn a_preview_counts_nothing_elsewhere_for_a_reader_of_every_repository() {
    let preview = read_by(SESSION, &[RELEASED, HUB]).await;

    assert_eq!(preview["refusedElsewhere"], serde_json::Value::Null);
}

#[tokio::test]
async fn a_preview_names_no_repository_to_a_reader_of_none_and_keeps_its_totals() {
    let preview = read_by(SESSION, &[]).await;

    assert_eq!(
        (
            &preview["refusedByRepository"],
            &preview["refusedElsewhere"],
            &preview["refused"],
            &preview["judged"]
        ),
        (
            &serde_json::json!([]),
            &serde_json::json!({ "repositories": 2, "artefacts": 3 }),
            &serde_json::json!(3),
            &serde_json::json!(5)
        )
    );
}

#[tokio::test]
async fn each_reader_of_one_preview_is_named_only_what_they_may_read() {
    let previews = previews(Answer::Impact);
    let router = reading(previews, &[HUB]);
    let asked = |cookie: &str| {
        Request::get(address())
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .expect("a request")
    };

    let alice_s = answered(router.clone(), asked(SESSION)).await.2;
    let bob_s = answered(router, asked(BOBS_SESSION)).await.2;

    assert_eq!(
        (
            &alice_s["refusedByRepository"],
            &bob_s["refusedByRepository"]
        ),
        (
            &serde_json::json!([{ "repository": "remote/hub", "artefacts": 2 }]),
            &serde_json::json!([{ "repository": "released", "artefacts": 1 }])
        )
    );
}

/// How many times the declared repositories are read to answer a preview refusing in `refusing`.
async fn reads_answering(refusing: usize) -> usize {
    let repositories = Released::default();
    let router = reading_through(
        previews(Answer::RefusingIn(refusing)),
        &[HUB],
        repositories.clone(),
    );

    answered(router, read_at(&address())).await;

    repositories.reads.load(Ordering::Relaxed)
}

#[tokio::test]
async fn a_preview_reads_the_repositories_as_often_whatever_how_many_it_refuses_in() {
    let (few, many) = (reads_answering(2).await, reads_answering(50).await);

    assert_eq!(few, many);
}
