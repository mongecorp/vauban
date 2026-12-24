use std::collections::HashMap;
use std::sync::Mutex;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use time::OffsetDateTime;
use time::macros::datetime;
use tower::ServiceExt;
use uuid::Uuid;
use vauban_identity_contract::{Caller, IdentityError, PrincipalId, PrincipalNames, Sessions};
use vauban_intel::contract::BaseScore;
use vauban_policy::application::port::{
    DenialAccess, DenialAccessError, Denials, DenialsError, StandingVerdict, StandingVerdicts,
    StandingVerdictsError,
};
use vauban_policy::domain::{
    Denial, DenialRef, Judged, LicenceShortfall, ProvenanceShortfall, RefusalKind, Severity,
    Verdict, VerdictKey, Waiver,
};
use vauban_policy::infrastructure::http::{DenialsApi, denials_router};
use vauban_provenance::contract::SignatureShortfall;
use vauban_storage::contract::Digest;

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

fn dana() -> PrincipalId {
    PrincipalId::from_uuid(Uuid::from_u128(9))
}

/// A principal the install no longer holds.
fn removed() -> PrincipalId {
    PrincipalId::from_uuid(Uuid::from_u128(11))
}

/// The principals the install holds: dana alone.
struct Directory;

impl PrincipalNames for Directory {
    async fn names(
        &self,
        principals: &[PrincipalId],
    ) -> Result<HashMap<PrincipalId, String>, IdentityError> {
        Ok(principals
            .iter()
            .filter(|principal| **principal == dana())
            .map(|principal| (*principal, "dana".to_owned()))
            .collect())
    }
}

/// The denial, its rule last changed by `author` and kept by their id.
fn set_by(author: PrincipalId) -> Denial {
    Denial {
        rule_author: author.as_uuid().to_string(),
        ..kept()
    }
}

const ARTEFACT: &str = "sha256:4f2a9c0e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e";

/// A denial kept with what it was judged on: an artefact in `team/app`, at advisory set 7.
fn judged() -> Denial {
    Denial {
        reference: DenialRef::from_kept("dn_0190f3a2b7c84d1e9f00a1b2c3d4e5f6".to_owned()),
        judged: Some(Judged {
            repository: "team/app".to_owned(),
            artefact: ARTEFACT.to_owned(),
            advisory_set: 7,
        }),
        severity: Some(Severity::Critical),
        fixed_version: Some("3.0.2".to_owned()),
        ..kept()
    }
}

/// The artefact's verdict as it stands now, under advisory set `advisory_set`, kept or judged for
/// the read.
#[derive(Clone)]
struct Current {
    advisory_set: i64,
    verdict: Option<fn(VerdictKey) -> Verdict>,
    is_kept: bool,
}

fn unjudged() -> Current {
    Current {
        advisory_set: 7,
        verdict: None,
        is_kept: false,
    }
}

impl StandingVerdicts for Current {
    async fn standing_verdict(
        &self,
        _: &Caller,
        repository: &str,
        _: Uuid,
        digest: &Digest,
    ) -> Result<Option<StandingVerdict>, StandingVerdictsError> {
        let key = VerdictKey {
            repository: repository.to_owned(),
            artefact_digest: digest.to_string(),
            artefact_facts_version: 1,
            matched_facts_version: 0,
            provenance_revision: 0,
            policy_version: 1,
            advisory_set_version: self.advisory_set,
            waiver_set_version: 1,
            signing_indexes: String::new(),
        };
        Ok(self.verdict.map(|verdict| StandingVerdict {
            verdict: verdict(key),
            is_kept: self.is_kept,
        }))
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
    may_waive: bool,
    asked_by: Mutex<Vec<PrincipalId>>,
    asked_to_waive: Mutex<Vec<Uuid>>,
}

impl DenialAccess for &'static Readers {
    async fn may_read(&self, caller: &Caller, _: Option<Uuid>) -> Result<bool, DenialAccessError> {
        self.asked_by
            .lock()
            .expect("the readers are not poisoned")
            .push(caller.principal());
        Ok(self.may_read)
    }

    async fn may_waive(&self, _: &Caller, authority: Uuid) -> Result<bool, DenialAccessError> {
        self.asked_to_waive
            .lock()
            .expect("the readers are not poisoned")
            .push(authority);
        Ok(self.may_waive)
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
        may_waive: false,
        asked_by: Mutex::default(),
        asked_to_waive: Mutex::default(),
    }))
}

/// Readers who may also waive in the denial's repository.
fn waivers() -> &'static Readers {
    Box::leak(Box::new(Readers {
        may_read: true,
        may_waive: true,
        asked_by: Mutex::default(),
        asked_to_waive: Mutex::default(),
    }))
}

/// The status and JSON body `GET /api/denials/{reference}` answers.
async fn get(
    denial: Denial,
    access: &'static Readers,
    reference: &str,
    cookie: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    judged_now(denial, unjudged(), access, reference, cookie).await
}

/// The status and JSON body `GET /api/denials/{reference}` answers while the artefact's verdict is
/// `current`.
async fn judged_now(
    denial: Denial,
    current: Current,
    access: &'static Readers,
    reference: &str,
    cookie: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    let router = denials_router(DenialsApi::new(
        Kept(denial),
        access,
        current,
        Session,
        Directory,
    ));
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
                "kind": "finding",
                "ruleAuthor": "alice",
                "ruleAuthorName": "alice",
                "ruleModifiedAt": "2026-12-01T09:00:00Z",
                "advisory": "CVE-2026-1234",
                "component": "pkg:deb/debian/openssl@3.0.1",
                "path": "/var/lib/dpkg/status",
                "waivable": true,
                "links": { "self": { "method": "GET", "href": format!("/api/denials/{reference}") } },
            })
        )
    );
}

#[tokio::test]
async fn names_who_set_the_rule_by_the_name_they_sign_in_with() {
    let denial = set_by(dana());
    let reference = denial.reference.as_str().to_owned();
    let (_, body) = get(denial, readers(true), &reference, Some(SESSION)).await;
    assert_eq!(body["ruleAuthorName"].as_str(), Some("dana"));
}

#[tokio::test]
async fn names_no_one_for_a_rule_whose_author_was_removed() {
    let denial = set_by(removed());
    let reference = denial.reference.as_str().to_owned();
    let (_, body) = get(denial, readers(true), &reference, Some(SESSION)).await;
    assert_eq!(body.get("ruleAuthorName"), None);
}

#[tokio::test]
async fn a_reader_gets_the_advisory_behind_the_denial_and_its_score() {
    let denial = Denial {
        advisory: Some("CVE-2026-1234".to_owned()),
        score: BaseScore::new(9.8),
        ..judged()
    };
    let reference = denial.reference.as_str().to_owned();
    let (_, body) = get(denial, readers(true), &reference, Some(SESSION)).await;
    assert_eq!(
        (&body["advisory"], &body["score"]),
        (&serde_json::json!("CVE-2026-1234"), &serde_json::json!(9.8))
    );
}

#[tokio::test]
async fn a_reader_gets_what_the_denial_was_judged_on_the_severity_and_the_fix() {
    let denial = judged();
    let reference = denial.reference.as_str().to_owned();
    let (_, body) = get(denial, readers(true), &reference, Some(SESSION)).await;
    assert_eq!(
        (
            &body["repository"],
            &body["artefact"],
            &body["advisorySet"],
            &body["severity"],
            &body["fixedVersion"],
        ),
        (
            &serde_json::json!("team/app"),
            &serde_json::json!(ARTEFACT),
            &serde_json::json!(7),
            &serde_json::json!("critical"),
            &serde_json::json!("3.0.2"),
        )
    );
}

async fn version_compared_read(is_version_compared: Option<bool>) -> Option<serde_json::Value> {
    let denial = Denial {
        is_version_compared,
        ..judged()
    };
    let reference = denial.reference.as_str().to_owned();
    let (_, body) = get(denial, readers(true), &reference, Some(SESSION)).await;
    body.get("isVersionCompared").cloned()
}

#[tokio::test]
async fn a_reader_gets_that_the_version_could_not_be_compared_with_the_advisory() {
    assert_eq!(
        version_compared_read(Some(false)).await,
        Some(serde_json::json!(false))
    );
}

#[tokio::test]
async fn a_reader_gets_that_the_version_was_compared_with_the_advisory() {
    assert_eq!(
        version_compared_read(Some(true)).await,
        Some(serde_json::json!(true))
    );
}

#[tokio::test]
async fn a_denial_kept_before_it_said_whether_the_version_was_compared_claims_neither() {
    assert_eq!(version_compared_read(None).await, None);
}

async fn severity_stated_read(is_severity_stated: Option<bool>) -> Option<serde_json::Value> {
    let denial = Denial {
        is_severity_stated,
        ..judged()
    };
    let reference = denial.reference.as_str().to_owned();
    let (_, body) = get(denial, readers(true), &reference, Some(SESSION)).await;
    body.get("isSeverityStated").cloned()
}

#[tokio::test]
async fn a_reader_gets_that_the_source_of_the_finding_states_no_severity() {
    assert_eq!(
        severity_stated_read(Some(false)).await,
        Some(serde_json::json!(false))
    );
}

#[tokio::test]
async fn a_reader_gets_that_the_source_of_the_finding_states_its_severity() {
    assert_eq!(
        severity_stated_read(Some(true)).await,
        Some(serde_json::json!(true))
    );
}

#[tokio::test]
async fn a_denial_kept_before_it_said_whether_severity_was_stated_claims_neither() {
    assert_eq!(severity_stated_read(None).await, None);
}

async fn score_stated_read(is_score_stated: Option<bool>) -> Option<serde_json::Value> {
    let denial = Denial {
        is_score_stated,
        ..judged()
    };
    let reference = denial.reference.as_str().to_owned();
    let (_, body) = get(denial, readers(true), &reference, Some(SESSION)).await;
    body.get("isScoreStated").cloned()
}

#[tokio::test]
async fn a_reader_gets_that_the_source_of_the_finding_states_no_score() {
    assert_eq!(
        score_stated_read(Some(false)).await,
        Some(serde_json::json!(false))
    );
}

#[tokio::test]
async fn a_denial_kept_before_it_said_whether_a_score_was_stated_claims_neither() {
    assert_eq!(score_stated_read(None).await, None);
}

#[tokio::test]
async fn a_denial_stands_while_the_artefact_s_current_verdict_is_still_it() {
    let denial = judged();
    let reference = denial.reference.as_str().to_owned();
    let current = Current {
        advisory_set: 7,
        verdict: Some(|key| Verdict::NonCompliant {
            key,
            denial: Box::new(judged()),
        }),
        is_kept: true,
    };
    let (_, body) = judged_now(denial, current, readers(true), &reference, Some(SESSION)).await;
    assert_eq!(body["standing"]["state"], "stands");
}

#[tokio::test]
async fn a_denial_is_superseded_once_the_artefact_s_current_verdict_has_changed() {
    let denial = judged();
    let reference = denial.reference.as_str().to_owned();
    let current = Current {
        advisory_set: 8,
        verdict: Some(|key| Verdict::Compliant { key }),
        is_kept: true,
    };
    let (_, body) = judged_now(denial, current, readers(true), &reference, Some(SESSION)).await;
    assert_eq!(
        body["standing"],
        serde_json::json!({
            "state": "superseded",
            "current": { "verdict": "compliant", "advisorySet": 8 },
        })
    );
}

#[tokio::test]
async fn a_denial_still_stands_once_judged_again_into_the_same_refusal_noting_the_newer_advisory_set()
 {
    let denial = judged();
    let reference = denial.reference.as_str().to_owned();
    let current = Current {
        advisory_set: 8,
        verdict: Some(|key| Verdict::NonCompliant {
            key,
            denial: Box::new(kept()),
        }),
        is_kept: true,
    };
    let (_, body) = judged_now(denial, current, readers(true), &reference, Some(SESSION)).await;
    assert_eq!(
        (
            &body["standing"]["state"],
            &body["standing"]["current"]["advisorySet"]
        ),
        (&serde_json::json!("stands"), &serde_json::json!(8))
    );
}

#[tokio::test]
async fn a_denial_that_still_stands_links_the_refusal_now_in_force() {
    let denial = judged();
    let reference = denial.reference.as_str().to_owned();
    let current = Current {
        advisory_set: 8,
        verdict: Some(|key| Verdict::NonCompliant {
            key,
            denial: Box::new(kept()),
        }),
        is_kept: true,
    };
    let (_, body) = judged_now(denial, current, readers(true), &reference, Some(SESSION)).await;
    assert!(
        body["standing"]["current"]["denial"]["href"]
            .as_str()
            .is_some_and(|href| href.starts_with("/api/denials/dn_") && !href.ends_with(&reference))
    );
}

/// A refusal of the same finding by another rule.
fn by_another_rule() -> Denial {
    Denial {
        rule: "no-high".to_owned(),
        ..kept()
    }
}

#[tokio::test]
async fn a_denial_is_superseded_once_another_rule_refuses_the_artefact() {
    let denial = judged();
    let reference = denial.reference.as_str().to_owned();
    let current = Current {
        advisory_set: 8,
        verdict: Some(|key| Verdict::NonCompliant {
            key,
            denial: Box::new(by_another_rule()),
        }),
        is_kept: true,
    };
    let (_, body) = judged_now(denial, current, readers(true), &reference, Some(SESSION)).await;
    assert_eq!(body["standing"]["state"], "superseded");
}

#[tokio::test]
async fn a_denial_superseded_by_another_refusal_links_the_one_now_in_force() {
    let denial = judged();
    let reference = denial.reference.as_str().to_owned();
    let current = Current {
        advisory_set: 8,
        verdict: Some(|key| Verdict::NonCompliant {
            key,
            denial: Box::new(by_another_rule()),
        }),
        is_kept: true,
    };
    let (_, body) = judged_now(denial, current, readers(true), &reference, Some(SESSION)).await;
    assert_eq!(body["standing"]["current"]["verdict"], "non-compliant");
    assert!(
        body["standing"]["current"]["denial"]["href"]
            .as_str()
            .is_some_and(|href| href.starts_with("/api/denials/dn_") && !href.ends_with(&reference))
    );
}

#[tokio::test]
async fn a_refusal_judged_for_the_read_is_kept_nowhere_so_no_link_to_it_is_offered() {
    let denial = judged();
    let reference = denial.reference.as_str().to_owned();
    let current = Current {
        advisory_set: 8,
        verdict: Some(|key| Verdict::NonCompliant {
            key,
            denial: Box::new(by_another_rule()),
        }),
        is_kept: false,
    };
    let (_, body) = judged_now(denial, current, readers(true), &reference, Some(SESSION)).await;
    assert_eq!(
        body["standing"],
        serde_json::json!({
            "state": "superseded",
            "current": { "verdict": "non-compliant", "advisorySet": 8 },
        })
    );
}

#[tokio::test]
async fn where_no_verdict_can_be_told_of_its_artefact_a_denial_s_standing_is_unknown() {
    let denial = judged();
    let reference = denial.reference.as_str().to_owned();
    let (_, body) = judged_now(denial, unjudged(), readers(true), &reference, Some(SESSION)).await;
    assert_eq!(body["standing"], serde_json::json!({ "state": "unknown" }));
}

#[tokio::test]
async fn a_denial_kept_before_it_named_its_artefact_has_no_standing() {
    let denial = kept();
    let reference = denial.reference.as_str().to_owned();
    let (_, body) = get(denial, readers(true), &reference, Some(SESSION)).await;
    assert_eq!(body.get("standing"), None);
}

#[tokio::test]
async fn offers_whoever_may_waive_a_waiver_of_the_finding_prefilled() {
    let denial = judged();
    let reference = denial.reference.as_str().to_owned();
    let (_, body) = get(denial, waivers(), &reference, Some(SESSION)).await;
    assert_eq!(
        body["links"]["waive"],
        serde_json::json!({
            "method": "POST",
            "href": "/api/waivers",
            "latestExpiry": Waiver::latest_expiry(OffsetDateTime::now_utc()).to_string(),
            "prefill": {
                "advisory": "CVE-2026-1234",
                "scope": {
                    "kind": "finding",
                    "artefact": ARTEFACT,
                    "component": "pkg:deb/debian/openssl@3.0.1",
                },
                "repository": "team/app",
            },
        })
    );
}

#[tokio::test]
async fn offers_whoever_may_waive_what_the_waiver_would_suppress_asked_before_granting() {
    let denial = judged();
    let reference = denial.reference.as_str().to_owned();
    let (_, body) = get(denial, waivers(), &reference, Some(SESSION)).await;
    assert_eq!(
        body["links"]["consequence"],
        serde_json::json!({ "method": "POST", "href": "/api/waiver-consequences" })
    );
}

#[tokio::test]
async fn offers_no_consequence_to_whoever_may_not_waive() {
    let denial = judged();
    let reference = denial.reference.as_str().to_owned();
    let (_, body) = get(denial, readers(true), &reference, Some(SESSION)).await;
    assert_eq!(body["links"].get("consequence"), None);
}

#[tokio::test]
async fn whether_one_may_waive_is_asked_of_the_denial_s_authority() {
    let denial = judged();
    let reference = denial.reference.as_str().to_owned();
    let access = waivers();
    get(denial, access, &reference, Some(SESSION)).await;
    assert_eq!(
        *access
            .asked_to_waive
            .lock()
            .expect("the readers are not poisoned"),
        vec![Uuid::from_u128(42)]
    );
}

#[tokio::test]
async fn offers_no_waiver_to_whoever_may_not_waive() {
    let denial = judged();
    let reference = denial.reference.as_str().to_owned();
    let (_, body) = get(denial, readers(true), &reference, Some(SESSION)).await;
    assert_eq!(body["links"].get("waive"), None);
}

#[tokio::test]
async fn offers_no_waiver_of_a_refusal_naming_no_finding() {
    let denial = Denial {
        advisory: None,
        component: None,
        ..judged()
    };
    let reference = denial.reference.as_str().to_owned();
    let access = waivers();
    let (_, body) = get(denial, access, &reference, Some(SESSION)).await;
    assert_eq!(
        (
            body["links"].get("waive"),
            access
                .asked_to_waive
                .lock()
                .expect("the readers are not poisoned")
                .len()
        ),
        (None, 0)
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

/// Identity, unreachable.
struct Unreachable;

impl PrincipalNames for Unreachable {
    async fn names(
        &self,
        _: &[PrincipalId],
    ) -> Result<HashMap<PrincipalId, String>, IdentityError> {
        Err(IdentityError::Unavailable("identity is down".into()))
    }
}

#[tokio::test]
async fn answers_the_denial_without_a_name_when_names_cannot_be_read() {
    let denial = set_by(dana());
    let reference = denial.reference.as_str().to_owned();
    let router = denials_router(DenialsApi::new(
        Kept(denial),
        readers(true),
        unjudged(),
        Session,
        Unreachable,
    ));
    let response = router
        .oneshot(
            Request::get(format!("/api/denials/{reference}"))
                .header("cookie", SESSION)
                .body(Body::empty())
                .expect("a request"),
        )
        .await
        .expect("a response");
    let status = response.status();
    let body: serde_json::Value = serde_json::from_slice(
        &to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("a body"),
    )
    .expect("a JSON body");

    assert_eq!(
        (status, body["rule"].as_str(), body.get("ruleAuthorName")),
        (StatusCode::OK, Some("no-critical"), None)
    );
}

#[tokio::test]
async fn denials_that_cannot_be_read_answer_service_unavailable() {
    let router = denials_router(DenialsApi::new(
        Unreadable,
        readers(true),
        unjudged(),
        Session,
        Directory,
    ));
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

#[test]
fn the_api_document_keeps_a_waiver_s_standing_apart_from_a_denial_s() {
    let document = serde_json::to_value(vauban_policy::infrastructure::http::openapi())
        .expect("the API document serialises");
    let schemas = &document["components"]["schemas"];
    assert_eq!(
        (
            schemas["StandingView"]["enum"]
                .as_array()
                .is_some_and(|states| states.contains(&serde_json::json!("in-force"))),
            schemas["DenialStandingView"].is_object(),
        ),
        (true, true)
    );
}

#[tokio::test]
async fn tells_any_reader_a_refusal_naming_a_finding_can_be_waived() {
    let denial = judged();
    let reference = denial.reference.as_str().to_owned();
    let (_, body) = get(denial, readers(true), &reference, Some(SESSION)).await;
    assert_eq!(body["waivable"], serde_json::json!(true));
}

#[tokio::test]
async fn tells_any_reader_no_waiver_can_clear_a_refusal_naming_no_finding() {
    let denial = Denial {
        advisory: None,
        component: None,
        ..judged()
    };
    let reference = denial.reference.as_str().to_owned();
    let (_, body) = get(denial, waivers(), &reference, Some(SESSION)).await;
    assert_eq!(body["waivable"], serde_json::json!(false));
}

#[tokio::test]
async fn a_reader_gets_why_no_signature_was_trusted_for_a_refusal_requiring_one() {
    let denial = Denial {
        signature: Some(SignatureShortfall::KeysNotVerified),
        ..Denial::mint(
            "signed".to_owned(),
            "alice".to_owned(),
            datetime!(2026-12-01 09:00 UTC),
        )
    };
    let reference = denial.reference.as_str().to_owned();

    let (_, body) = get(denial, readers(true), &reference, Some(SESSION)).await;

    assert_eq!(body["signature"], serde_json::json!("keys-not-verified"));
}

#[tokio::test]
async fn a_reader_gets_when_the_age_is_counted_from_for_a_refusal_for_age() {
    let denial = Denial {
        age_counted_from: Some(datetime!(2026-11-01 09:00 UTC)),
        ..kept()
    };
    let reference = denial.reference.as_str().to_owned();

    let (_, body) = get(denial, readers(true), &reference, Some(SESSION)).await;

    assert_eq!(body["ageCountedFrom"], "2026-11-01T09:00:00Z");
}

#[tokio::test]
async fn a_reader_gets_the_untrusted_signer_and_the_repository_whose_trust_judged_it() {
    let denial = Denial {
        signature: Some(SignatureShortfall::SignedByUntrusted {
            identity: "ci@example.com".to_owned(),
            issuer: Some("https://accounts.google.com".to_owned()),
        }),
        trusted_by: Some("acme/releases".to_owned()),
        ..Denial::mint(
            "signed".to_owned(),
            "alice".to_owned(),
            datetime!(2026-12-01 09:00 UTC),
        )
    };
    let reference = denial.reference.as_str().to_owned();

    let (_, body) = get(denial, readers(true), &reference, Some(SESSION)).await;

    assert_eq!(
        (
            &body["signature"],
            &body["signedBy"],
            &body["signedByIssuer"],
            &body["trustDeclaredBy"],
            &body["links"]["trust"],
        ),
        (
            &serde_json::json!("signed-by-untrusted"),
            &serde_json::json!("ci@example.com"),
            &serde_json::json!("https://accounts.google.com"),
            &serde_json::json!("acme/releases"),
            &serde_json::json!({ "method": "GET", "href": "/api/repository-trust/acme/releases" }),
        )
    );
}

fn refused_for_its_signature() -> Denial {
    Denial {
        signature: Some(SignatureShortfall::Unsigned),
        trusted_by: Some("acme/releases".to_owned()),
        ..kept()
    }
}

#[tokio::test]
async fn offers_no_trust_link_to_whoever_reads_the_denial_without_signing_in() {
    let denial = refused_for_its_signature();
    let reference = denial.reference.as_str().to_owned();

    let (_, body) = get(denial, readers(true), &reference, None).await;

    assert!(body["links"].get("trust").is_none(), "{body}");
}

#[tokio::test]
async fn offers_no_trust_link_on_a_refusal_requiring_no_signature() {
    let denial = Denial {
        trusted_by: Some("acme/releases".to_owned()),
        ..kept()
    };
    let reference = denial.reference.as_str().to_owned();

    let (_, body) = get(denial, readers(true), &reference, Some(SESSION)).await;

    assert!(body["links"].get("trust").is_none(), "{body}");
}

#[tokio::test]
async fn a_refusal_by_a_rule_requiring_no_signature_names_no_signature() {
    let denial = kept();
    let reference = denial.reference.as_str().to_owned();

    let (_, body) = get(denial, readers(true), &reference, Some(SESSION)).await;

    assert!(body.get("signature").is_none(), "{body}");
}

fn refused_by(rule: &str) -> Denial {
    Denial::mint(
        rule.to_owned(),
        "alice".to_owned(),
        datetime!(2026-12-01 09:00 UTC),
    )
}

async fn read(denial: Denial) -> serde_json::Value {
    let reference = denial.reference.as_str().to_owned();
    get(denial, readers(true), &reference, Some(SESSION))
        .await
        .1
}

#[tokio::test]
async fn a_denial_names_the_kind_of_rule_that_refused() {
    let denial = Denial {
        kind: Some(RefusalKind::AdvisoryData),
        ..refused_by("fresh-advisories")
    };

    assert_eq!(read(denial).await["kind"], "advisory-data");
}

#[tokio::test]
async fn a_denial_kept_before_its_kind_was_recorded_is_told_from_what_it_holds() {
    let denial = Denial {
        component: Some("pkg:npm/left-pad@1.3.0".to_owned()),
        path: Some("/app/node_modules/left-pad/package.json".to_owned()),
        ..refused_by("no-gpl")
    };

    assert_eq!(read(denial).await["kind"], "licence");
}

#[tokio::test]
async fn a_denial_kept_before_whose_kind_nothing_tells_is_of_an_unknown_kind() {
    assert_eq!(read(refused_by("fresh")).await["kind"], "unknown");
}

#[tokio::test]
async fn a_refusal_for_provenance_built_elsewhere_names_what_it_claims_and_what_is_required() {
    let denial = Denial {
        kind: Some(RefusalKind::Provenance),
        provenance: Some(ProvenanceShortfall::BuiltElsewhere {
            attestation: ATTESTATION.to_owned(),
            builder: "https://ci.example/runner".to_owned(),
            source: "git+https://git.example/fork".to_owned(),
            required_builder: None,
            required_source: Some("git+https://git.example/app".to_owned()),
        }),
        trusted_by: Some("acme/releases".to_owned()),
        ..refused_by("built-by-ci")
    };

    let body = read(denial).await;

    assert_eq!(
        (&body["provenance"], &body["trustDeclaredBy"]),
        (
            &serde_json::json!({
                "shortfall": "built-elsewhere",
                "attestation": ATTESTATION,
                "builder": "https://ci.example/runner",
                "source": "git+https://git.example/fork",
                "requiredSource": "git+https://git.example/app",
            }),
            &serde_json::json!("acme/releases")
        )
    );
}

#[tokio::test]
async fn a_refusal_for_provenance_that_does_not_verify_says_why_in_a_sentence() {
    let denial = Denial {
        provenance: Some(ProvenanceShortfall::Unverified {
            is_yet_to_read: false,
            attestation: ATTESTATION.to_owned(),
            why: "it is about another artefact".to_owned(),
            required_builder: Some("https://ci.example/runner".to_owned()),
            required_source: None,
        }),
        ..refused_by("built-by-ci")
    };

    assert_eq!(
        read(denial).await["provenance"],
        serde_json::json!({
            "shortfall": "unverified",
            "attestation": ATTESTATION,
            "notVerifiedBecause": "It is about another artefact.",
            "requiredBuilder": "https://ci.example/runner",
        })
    );
}

#[tokio::test]
async fn a_refusal_for_provenance_signed_by_an_untrusted_signer_names_the_signer() {
    let denial = Denial {
        provenance: Some(ProvenanceShortfall::SignedByUntrusted {
            attestation: ATTESTATION.to_owned(),
            identity: "ci@example.com".to_owned(),
            issuer: "https://accounts.google.com".to_owned(),
        }),
        ..refused_by("built-by-ci")
    };

    assert_eq!(
        read(denial).await["provenance"],
        serde_json::json!({
            "shortfall": "signed-by-untrusted",
            "attestation": ATTESTATION,
            "signedBy": { "identity": "ci@example.com", "issuer": "https://accounts.google.com" },
        })
    );
}

#[tokio::test]
async fn a_refusal_of_a_kind_of_artefact_whose_provenance_is_never_read_says_so() {
    let denial = Denial {
        provenance: Some(ProvenanceShortfall::NotReadForPackages),
        ..refused_by("built-by-ci")
    };

    assert_eq!(
        read(denial).await["provenance"],
        serde_json::json!({ "shortfall": "never-read-for-this-kind" })
    );
}

#[tokio::test]
async fn a_refusal_for_no_provenance_names_what_is_required() {
    let denial = Denial {
        provenance: Some(ProvenanceShortfall::NoneAttached {
            is_upstream_to_ask: false,
            required_builder: Some("https://ci.example/runner".to_owned()),
            required_source: Some("git+https://git.example/app".to_owned()),
        }),
        ..refused_by("built-by-ci")
    };

    assert_eq!(
        read(denial).await["provenance"],
        serde_json::json!({
            "shortfall": "none-attached",
            "requiredBuilder": "https://ci.example/runner",
            "requiredSource": "git+https://git.example/app",
        })
    );
}

#[tokio::test]
async fn a_refusal_for_a_provenance_its_upstream_could_not_be_asked_for_says_so() {
    let denial = Denial {
        provenance: Some(ProvenanceShortfall::NoneAttached {
            is_upstream_to_ask: true,
            required_builder: None,
            required_source: None,
        }),
        ..refused_by("built-by-ci")
    };

    assert_eq!(
        read(denial).await["provenance"],
        serde_json::json!({ "shortfall": "upstream-not-asked" })
    );
}

const ATTESTATION: &str = "sha256:5555555555555555555555555555555555555555555555555555555555555555";

fn refused_for_licence(licence: Option<LicenceShortfall>) -> Denial {
    Denial {
        advisory: None,
        component: Some("pkg:npm/left-pad@1.3.0".to_owned()),
        path: Some("/app/node_modules/left-pad/package.json".to_owned()),
        kind: Some(RefusalKind::Licence),
        licence,
        ..kept()
    }
}

async fn licence_read(licence: Option<LicenceShortfall>) -> serde_json::Value {
    let denial = refused_for_licence(licence);
    let reference = denial.reference.as_str().to_owned();
    let (_, body) = get(denial, readers(true), &reference, Some(SESSION)).await;
    body["licence"].clone()
}

#[tokio::test]
async fn a_reader_gets_the_licence_a_policy_does_not_allow_as_read() {
    let licence = licence_read(Some(LicenceShortfall::NotAllowed {
        expression: "GPL-3.0-only".to_owned(),
    }))
    .await;

    assert_eq!(
        licence,
        serde_json::json!({ "shortfall": "not-allowed", "expression": "GPL-3.0-only" })
    );
}

#[tokio::test]
async fn a_reader_gets_a_licence_that_could_not_be_determined() {
    let licence = licence_read(Some(LicenceShortfall::Undetermined)).await;

    assert_eq!(licence, serde_json::json!({ "shortfall": "undetermined" }));
}

#[tokio::test]
async fn a_licence_refusal_kept_before_its_shortfall_carries_no_licence() {
    let licence = licence_read(None).await;

    assert_eq!(licence, serde_json::Value::Null);
}

#[tokio::test]
async fn a_refusal_by_another_rule_carries_no_licence() {
    let denial = kept();
    let reference = denial.reference.as_str().to_owned();

    let (_, body) = get(denial, readers(true), &reference, Some(SESSION)).await;

    assert_eq!(body.get("licence"), None);
}
