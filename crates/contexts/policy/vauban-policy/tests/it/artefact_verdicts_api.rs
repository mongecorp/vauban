//! `/api/artefacts/{digest}/verdicts`: the artefact's verdict in each repository the caller may
//! read, as a pull there would meet it.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use vauban_intel::contract::Scoring;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::macros::datetime;
use tower::ServiceExt;
use uuid::Uuid;
use vauban_identity_contract::{Caller, IdentityError, PrincipalId, Sessions};
use vauban_intel::contract::{ComparedComponents, Comparison, FindingsUnavailable};
use vauban_policy::application::JudgingError;
use vauban_policy::application::port::{
    Attachment, Attachments, AttachmentsUnavailable, ForeseeJudgement, Judgement, WaiverAccess,
    WaiverAccessError,
};
use vauban_policy::domain::{
    Denial, Finding, JudgedFinding, LicenceShortfall, RefusalKind, Severity, UnevaluableReason,
    Verdict, VerdictKey, Waiver,
};
use vauban_policy::infrastructure::http::{ArtefactVerdictsApi, artefact_verdicts_router};
use vauban_provenance::contract::{SignatureShortfall, SignatureStanding};
use vauban_registry::contract::{
    ArtefactPlacements, Placement, PlacementsError, PromotionTargets, PromotionTargetsError,
};
use vauban_storage::contract::Digest;

use crate::attached::Attached;

const SESSION: &str = "vauban_session=a-live-session";
const DIGEST: &str = "sha256:4f2a9c0e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e";

fn placement(repository: &str) -> Placement {
    Placement {
        repository: repository.to_owned(),
        authority: Uuid::from_u128(1),
        media_type: "application/vnd.oci.image.manifest.v1+json".to_owned(),
        tags: Vec::new(),
        is_released: false,
        pushed_at: datetime!(2026-12-01 09:00 UTC),
        aged_from: datetime!(2026-12-01 09:00 UTC),
        package: None,
    }
}

fn key(repository: &str) -> VerdictKey {
    VerdictKey {
        repository: repository.to_owned(),
        artefact_digest: DIGEST.to_owned(),
        artefact_facts_version: 1,
        matched_facts_version: 0,
        provenance_revision: 0,
        policy_version: 7,
        advisory_set_version: 42,
        waiver_set_version: 3,
        signing_indexes: String::new(),
    }
}

/// What the caller may read of where the artefact is held: the registry's check, as a double.
struct Readable(Vec<Placement>);

impl ArtefactPlacements for Readable {
    async fn readable(
        &self,
        _: &Caller,
        digest: &Digest,
    ) -> Result<Vec<Placement>, PlacementsError> {
        Ok(if digest.to_string() == DIGEST {
            self.0.clone()
        } else {
            Vec::new()
        })
    }
}

/// Each repository's verdict as the test says, judged on the findings it says, and kept or not as
/// it says.
struct Foresee(
    HashMap<String, Verdict>,
    Vec<JudgedFinding>,
    bool,
    (Option<SignatureStanding>, Option<String>),
);

impl ForeseeJudgement for Foresee {
    async fn foresee_judgement(
        &self,
        repository: &str,
        _: Uuid,
        _: &Digest,
        _: OffsetDateTime,
        _: OffsetDateTime,
    ) -> Result<Judgement, JudgingError> {
        let verdict = self
            .0
            .get(repository)
            .cloned()
            .ok_or_else(|| JudgingError("an input could not be read".into()))?;
        Ok(Judgement {
            verdict,
            findings: self.1.clone(),
            is_kept: self.2,
            signature: self.3.0.clone(),
            signed_index: self.3.1.clone(),
            supplied: None,
            provenance_index: None,
        })
    }
}

/// Compliant, whatever is asked, keeping when each artefact's age was counted from.
#[derive(Clone, Default)]
struct AgesAsked(Arc<Mutex<Vec<OffsetDateTime>>>);

impl ForeseeJudgement for AgesAsked {
    async fn foresee_judgement(
        &self,
        repository: &str,
        _: Uuid,
        _: &Digest,
        aged_from: OffsetDateTime,
        _: OffsetDateTime,
    ) -> Result<Judgement, JudgingError> {
        self.0.lock().expect("an unpoisoned record").push(aged_from);
        Ok(Judgement {
            verdict: Verdict::Compliant {
                key: key(repository),
            },
            findings: Vec::new(),
            is_kept: false,
            signature: None,
            signed_index: None,
            supplied: None,
            provenance_index: None,
        })
    }
}

/// Whether the caller may waive, wherever it is asked; `None` while it cannot be told.
struct Waiving(Option<bool>);

impl WaiverAccess for Waiving {
    async fn may_read(&self, _: &Caller, _: Uuid) -> Result<bool, WaiverAccessError> {
        Ok(true)
    }

    async fn may_waive(&self, _: &Caller, _: Uuid) -> Result<bool, WaiverAccessError> {
        self.0
            .ok_or_else(|| WaiverAccessError("identity is down".into()))
    }

    async fn waivable(&self, _: &Caller) -> Result<Vec<Uuid>, WaiverAccessError> {
        Ok(Vec::new())
    }

    async fn readable_among(
        &self,
        _: &Caller,
        authorities: &[Uuid],
    ) -> Result<HashSet<Uuid>, WaiverAccessError> {
        Ok(authorities.iter().copied().collect())
    }

    async fn waivable_among(
        &self,
        _: &Caller,
        authorities: &[Uuid],
    ) -> Result<HashSet<Uuid>, WaiverAccessError> {
        Ok(if self.0 == Some(true) {
            authorities.iter().copied().collect()
        } else {
            HashSet::new()
        })
    }
}

/// Whether the caller may promote the artefact into some target, wherever it is asked; `None`
/// while it cannot be told.
struct Promotable(Option<bool>);

impl PromotionTargets for Promotable {
    async fn has_target(
        &self,
        _: &Caller,
        _: &Digest,
        _: &str,
    ) -> Result<bool, PromotionTargetsError> {
        self.0
            .ok_or_else(|| PromotionTargetsError("the registry is down".into()))
    }
}

/// Forty of the artefact's hundred and one components, not compared with any advisory.
#[derive(Clone, Default)]
struct FortyUncompared(Arc<Mutex<usize>>);

impl ComparedComponents for FortyUncompared {
    async fn comparison(&self, _: &str) -> Result<Option<Comparison>, FindingsUnavailable> {
        *self.0.lock().expect("an unpoisoned count") += 1;
        Ok(Some(Comparison {
            components: 101,
            uncompared: 40,
            uncompared_systems: vec!["Go".to_owned()],
        }))
    }
}

/// The artefact's one component, counted once its composition is recorded: while it is first judged.
struct ComposedWhileJudged(AgesAsked);

impl ComparedComponents for ComposedWhileJudged {
    async fn comparison(&self, _: &str) -> Result<Option<Comparison>, FindingsUnavailable> {
        let is_composed = !self.0.0.lock().expect("an unpoisoned record").is_empty();
        Ok(is_composed.then(|| Comparison {
            components: 1,
            uncompared: 0,
            uncompared_systems: Vec::new(),
        }))
    }
}

struct Session;

impl Sessions for Session {
    async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
        Ok((cookie_header == SESSION)
            .then(|| Caller::unscoped(PrincipalId::from_uuid(Uuid::from_u128(7)))))
    }
}

async fn get(
    readable: Vec<Placement>,
    verdicts: Vec<(&str, Verdict)>,
    digest: &str,
) -> (StatusCode, Value) {
    get_finding(Vec::new(), readable, verdicts, digest).await
}

async fn get_finding(
    findings: Vec<JudgedFinding>,
    readable: Vec<Placement>,
    verdicts: Vec<(&str, Verdict)>,
    digest: &str,
) -> (StatusCode, Value) {
    asked(findings, false, readable, verdicts, digest).await
}

async fn asked_by(may_waive: bool, verdicts: Vec<(&str, Verdict)>) -> (StatusCode, Value) {
    answered(
        (None, None),
        Vec::new(),
        false,
        (Some(may_waive), Some(false)),
        vec![placement("released/app")],
        verdicts,
        DIGEST,
    )
    .await
}

/// The verdict `verdict` in `released/app`, as a caller who may promote it somewhere or not asks.
async fn promotable_by(may_promote: bool, verdict: Verdict) -> Value {
    let (_, verdicts) = answered(
        (None, None),
        Vec::new(),
        false,
        (Some(false), Some(may_promote)),
        vec![placement("released/app")],
        vec![("released/app", verdict)],
        DIGEST,
    )
    .await;
    verdicts["verdicts"][0]["affordances"].clone()
}

async fn asked(
    findings: Vec<JudgedFinding>,
    is_kept: bool,
    readable: Vec<Placement>,
    verdicts: Vec<(&str, Verdict)>,
    digest: &str,
) -> (StatusCode, Value) {
    answered(
        (None, None),
        findings,
        is_kept,
        (Some(false), Some(false)),
        readable,
        verdicts,
        digest,
    )
    .await
}

async fn answered(
    signature: (Option<SignatureStanding>, Option<String>),
    findings: Vec<JudgedFinding>,
    is_kept: bool,
    may: (Option<bool>, Option<bool>),
    readable: Vec<Placement>,
    verdicts: Vec<(&str, Verdict)>,
    digest: &str,
) -> (StatusCode, Value) {
    let judged = (signature, findings, is_kept);
    answered_with(Attached::default(), judged, may, readable, verdicts, digest).await
}

async fn answered_with(
    attached: impl Attachments + 'static,
    (signature, findings, is_kept): (
        (Option<SignatureStanding>, Option<String>),
        Vec<JudgedFinding>,
        bool,
    ),
    (may_waive, may_promote): (Option<bool>, Option<bool>),
    readable: Vec<Placement>,
    verdicts: Vec<(&str, Verdict)>,
    digest: &str,
) -> (StatusCode, Value) {
    let router = artefact_verdicts_router(ArtefactVerdictsApi::new(
        Readable(readable),
        Foresee(
            verdicts
                .into_iter()
                .map(|(repository, verdict)| (repository.to_owned(), verdict))
                .collect(),
            findings,
            is_kept,
            signature,
        ),
        attached,
        Waiving(may_waive),
        Promotable(may_promote),
        FortyUncompared::default(),
        Session,
    ));
    let request = Request::get(format!("/api/artefacts/{digest}/verdicts"))
        .header(header::COOKIE, SESSION)
        .body(Body::empty())
        .expect("a request");
    let response = router.oneshot(request).await.expect("a response");
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body");
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

#[tokio::test]
async fn an_image_fetched_again_is_judged_by_the_age_a_pull_would_judge_it_by() {
    let first_fetched = datetime!(2026-10-01 09:00 UTC);
    let fetched_again = Placement {
        aged_from: first_fetched,
        ..placement("mirror/app")
    };
    let judging = AgesAsked::default();
    let router = artefact_verdicts_router(ArtefactVerdictsApi::new(
        Readable(vec![fetched_again]),
        judging.clone(),
        Attached::default(),
        Waiving(Some(false)),
        Promotable(Some(false)),
        FortyUncompared::default(),
        Session,
    ));
    let request = Request::get(format!("/api/artefacts/{DIGEST}/verdicts"))
        .header(header::COOKIE, SESSION)
        .body(Body::empty())
        .expect("a request");

    let response = router.oneshot(request).await.expect("a response");

    assert_eq!(response.status(), StatusCode::OK);
    let asked = judging.0.lock().expect("an unpoisoned record");
    assert_eq!(*asked, [first_fetched]);
}

#[tokio::test]
async fn answers_the_verdict_in_each_repository_the_caller_may_read_with_what_it_is_as_of() {
    let (status, verdicts) = get(
        vec![placement("released/app")],
        vec![(
            "released/app",
            Verdict::Compliant {
                key: key("released/app"),
            },
        )],
        DIGEST,
    )
    .await;

    assert_eq!(
        (status, verdicts),
        (
            StatusCode::OK,
            json!({
                "verdicts": [{
                    "repository": "released/app",
                    "verdict": "compliant",
                    "asOf": { "policyVersion": 7, "advisorySet": 42, "waiverSet": 3 },
                    "findings": [],
                    "comparison": { "components": 101, "uncompared": 40, "uncomparedSystems": ["Go"] },
                    "affordances": {},
                }]
            })
        )
    );
}

fn high_finding(waived_by: Option<Uuid>) -> JudgedFinding {
    JudgedFinding {
        finding: Finding {
            advisory: "CVE-2026-1234".to_owned(),
            component: "pkg:deb/debian/openssl@3.0.9-1".to_owned(),
            path: "/var/lib/dpkg/status".to_owned(),
            severity: Severity::High,
            is_severity_stated: true,
            is_version_compared: true,
            is_informational: false,
            scoring: Scoring::NotScoredYet,
            fixed_version: Some("3.0.9-2".to_owned()),
        },
        waived_by,
    }
}

async fn judged_on(finding: JudgedFinding) -> Value {
    let (_, verdicts) = get_finding(
        vec![finding],
        vec![placement("released/app")],
        vec![(
            "released/app",
            Verdict::Compliant {
                key: key("released/app"),
            },
        )],
        DIGEST,
    )
    .await;
    verdicts["verdicts"][0]["findings"].clone()
}

#[tokio::test]
async fn carries_the_findings_it_was_judged_on() {
    let findings = judged_on(high_finding(None)).await;

    assert_eq!(
        findings,
        json!([{
            "advisory": "CVE-2026-1234",
            "component": "pkg:deb/debian/openssl@3.0.9-1",
            "severity": "high",
        }])
    );
}

#[tokio::test]
async fn marks_a_finding_a_waiver_covered_with_that_waiver() {
    let waiver = Uuid::from_u128(9);

    let findings = judged_on(high_finding(Some(waiver))).await;

    assert_eq!(findings[0]["waivedBy"], json!(waiver.to_string()));
}

#[tokio::test]
async fn names_the_rule_and_finding_a_refusal_would_give() {
    let mut denial = Denial::mint(
        "no-critical".to_owned(),
        "bob".to_owned(),
        datetime!(2026-12-01 09:00 UTC),
    );
    denial.advisory = Some("CVE-2026-1234".to_owned());
    denial.component = Some("pkg:deb/debian/openssl@3.0.9-1".to_owned());
    let (_, verdicts) = get(
        vec![placement("released/app")],
        vec![(
            "released/app",
            Verdict::NonCompliant {
                key: key("released/app"),
                denial: Box::new(denial),
            },
        )],
        DIGEST,
    )
    .await;

    assert_eq!(
        verdicts["verdicts"][0]["refusal"],
        json!({
            "rule": "no-critical",
            "advisory": "CVE-2026-1234",
            "component": "pkg:deb/debian/openssl@3.0.9-1",
        })
    );
    assert_eq!(verdicts["verdicts"][0]["verdict"], "non-compliant");
}

#[tokio::test]
async fn names_the_licence_a_licence_refusal_would_give() {
    let mut denial = Denial::mint(
        "no-gpl".to_owned(),
        "bob".to_owned(),
        datetime!(2026-12-01 09:00 UTC),
    );
    denial.component = Some("pkg:npm/left-pad@1.3.0".to_owned());
    denial.kind = Some(RefusalKind::Licence);
    denial.licence = Some(LicenceShortfall::NotAllowed {
        expression: "GPL-3.0-only".to_owned(),
    });
    let (_, verdicts) = get(
        vec![placement("released/app")],
        vec![(
            "released/app",
            Verdict::NonCompliant {
                key: key("released/app"),
                denial: Box::new(denial),
            },
        )],
        DIGEST,
    )
    .await;

    assert_eq!(
        verdicts["verdicts"][0]["refusal"],
        json!({
            "rule": "no-gpl",
            "component": "pkg:npm/left-pad@1.3.0",
            "licence": { "shortfall": "not-allowed", "expression": "GPL-3.0-only" },
        })
    );
}

/// The refusal of a non-compliant verdict, kept or not as `is_kept` says, and its denial.
async fn refusal_of(is_kept: bool) -> (Value, Denial) {
    let denial = Denial::mint(
        "no-critical".to_owned(),
        "bob".to_owned(),
        datetime!(2026-12-01 09:00 UTC),
    );
    let (_, verdicts) = asked(
        Vec::new(),
        is_kept,
        vec![placement("released/app")],
        vec![(
            "released/app",
            Verdict::NonCompliant {
                key: key("released/app"),
                denial: Box::new(denial.clone()),
            },
        )],
        DIGEST,
    )
    .await;
    (verdicts["verdicts"][0]["refusal"].clone(), denial)
}

#[tokio::test]
async fn names_the_denial_a_kept_refusal_resolves_at() {
    let (refusal, denial) = refusal_of(true).await;

    assert_eq!(refusal["reference"], json!(denial.reference.as_str()));
}

#[tokio::test]
async fn names_no_denial_for_a_refusal_foreseen_but_not_yet_met() {
    let (refusal, _) = refusal_of(false).await;

    assert_eq!(refusal.get("reference"), None);
}

#[tokio::test]
async fn answers_an_unevaluable_verdict_as_its_own_state_with_why_never_as_a_refusal() {
    let (_, verdicts) = get(
        vec![placement("released/app")],
        vec![(
            "released/app",
            Verdict::Unevaluable {
                key: key("released/app"),
                reason: UnevaluableReason::CompositionUnknown,
            },
        )],
        DIGEST,
    )
    .await;

    assert_eq!(
        (
            &verdicts["verdicts"][0]["verdict"],
            &verdicts["verdicts"][0]["unevaluable"],
            verdicts["verdicts"][0].get("refusal")
        ),
        (&json!("unevaluable"), &json!("composition-unknown"), None)
    );
}

#[tokio::test]
async fn answers_an_artefact_whose_composition_is_not_recorded_yet_as_pending_for_that_reason() {
    let (_, verdicts) = get(
        vec![placement("released/app")],
        vec![(
            "released/app",
            Verdict::Unevaluable {
                key: key("released/app"),
                reason: UnevaluableReason::CompositionNotRecorded,
            },
        )],
        DIGEST,
    )
    .await;

    assert_eq!(
        (
            &verdicts["verdicts"][0]["verdict"],
            &verdicts["verdicts"][0]["unevaluable"]
        ),
        (&json!("pending"), &json!("composition-not-recorded"))
    );
}

#[tokio::test]
async fn answers_an_artefact_not_matched_yet_as_pending_for_that_reason() {
    let (_, verdicts) = get(
        vec![placement("released/app")],
        vec![(
            "released/app",
            Verdict::Unevaluable {
                key: key("released/app"),
                reason: UnevaluableReason::FindingsNotMatched,
            },
        )],
        DIGEST,
    )
    .await;

    assert_eq!(
        (
            &verdicts["verdicts"][0]["verdict"],
            &verdicts["verdicts"][0]["unevaluable"]
        ),
        (&json!("pending"), &json!("findings-not-matched"))
    );
}

#[tokio::test]
async fn answers_an_artefact_whose_matching_was_given_up_on_as_given_up_for_that_reason() {
    let (_, verdicts) = get(
        vec![placement("released/app")],
        vec![(
            "released/app",
            Verdict::Unevaluable {
                key: key("released/app"),
                reason: UnevaluableReason::MatchingGivenUp,
            },
        )],
        DIGEST,
    )
    .await;

    assert_eq!(
        (
            &verdicts["verdicts"][0]["verdict"],
            &verdicts["verdicts"][0]["unevaluable"]
        ),
        (&json!("given-up"), &json!("matching-given-up"))
    );
}

#[tokio::test]
async fn lists_verdicts_only_in_the_repositories_the_caller_may_read() {
    let (_, verdicts) = get(
        vec![placement("released/app")],
        vec![
            (
                "released/app",
                Verdict::Compliant {
                    key: key("released/app"),
                },
            ),
            (
                "team-b/app",
                Verdict::Compliant {
                    key: key("team-b/app"),
                },
            ),
        ],
        DIGEST,
    )
    .await;

    let repositories: Vec<&str> = verdicts["verdicts"]
        .as_array()
        .expect("verdicts")
        .iter()
        .map(|verdict| verdict["repository"].as_str().expect("a repository"))
        .collect();
    assert_eq!(repositories, ["released/app"]);
}

#[tokio::test]
async fn answers_a_caller_who_reads_none_of_its_repositories_as_for_an_unknown_digest() {
    let (unreadable, unreadable_problem) = get(
        vec![],
        vec![(
            "released/app",
            Verdict::Compliant {
                key: key("released/app"),
            },
        )],
        DIGEST,
    )
    .await;
    let other = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
    let (unknown, unknown_problem) = get(vec![placement("released/app")], vec![], other).await;

    assert_eq!(
        (unreadable, unreadable_problem),
        (StatusCode::NOT_FOUND, unknown_problem)
    );
    assert_eq!(unknown, StatusCode::NOT_FOUND);
}

/// A refusal of the artefact in `released/app` over a finding a waiver could name.
fn refused() -> Verdict {
    let mut denial = Denial::mint(
        "no-critical".to_owned(),
        "bob".to_owned(),
        datetime!(2026-12-01 09:00 UTC),
    );
    denial.advisory = Some("CVE-2026-1234".to_owned());
    denial.component = Some("pkg:deb/debian/openssl@3.0.9-1".to_owned());
    Verdict::NonCompliant {
        key: key("released/app"),
        denial: Box::new(denial),
    }
}

#[tokio::test]
async fn offers_whoever_may_waive_there_a_waiver_of_the_refusal_s_finding_prefilled() {
    let (_, verdicts) = asked_by(true, vec![("released/app", refused())]).await;

    assert_eq!(
        verdicts["verdicts"][0]["affordances"],
        json!({
            "waive": {
                "method": "POST",
                "href": "/api/waivers",
                "latestExpiry": Waiver::latest_expiry(OffsetDateTime::now_utc()).to_string(),
                "prefill": {
                    "advisory": "CVE-2026-1234",
                    "scope": {
                        "kind": "finding",
                        "artefact": DIGEST,
                        "component": "pkg:deb/debian/openssl@3.0.9-1",
                    },
                    "repository": "released/app",
                },
            },
            "consequence": { "method": "POST", "href": "/api/waiver-consequences" },
        })
    );
}

#[tokio::test]
async fn offers_no_waiver_to_whoever_may_not_waive_there() {
    let (_, verdicts) = asked_by(false, vec![("released/app", refused())]).await;

    assert_eq!(verdicts["verdicts"][0]["affordances"], json!({}));
}

#[tokio::test]
async fn offers_no_waiver_of_a_verdict_that_refuses_nothing() {
    let (_, verdicts) = asked_by(
        true,
        vec![(
            "released/app",
            Verdict::Compliant {
                key: key("released/app"),
            },
        )],
    )
    .await;

    assert_eq!(verdicts["verdicts"][0]["affordances"], json!({}));
}

#[tokio::test]
async fn offers_no_waiver_of_a_refusal_that_names_no_advisory() {
    let licence_only = Verdict::NonCompliant {
        key: key("released/app"),
        denial: Box::new(Denial::mint(
            "no-gpl".to_owned(),
            "bob".to_owned(),
            datetime!(2026-12-01 09:00 UTC),
        )),
    };

    let (_, verdicts) = asked_by(true, vec![("released/app", licence_only)]).await;

    assert_eq!(verdicts["verdicts"][0]["affordances"], json!({}));
}

#[tokio::test]
async fn offers_choosing_where_to_promote_it_to_whoever_may_promote_it_somewhere() {
    let affordances = promotable_by(
        true,
        Verdict::Compliant {
            key: key("released/app"),
        },
    )
    .await;

    assert_eq!(
        affordances["promote"],
        json!({
            "method": "GET",
            "href": format!("/api/artefacts/{DIGEST}/promotion-targets?from=released/app"),
        })
    );
}

#[tokio::test]
async fn offers_no_promoting_to_whoever_may_promote_it_nowhere() {
    let affordances = promotable_by(
        false,
        Verdict::Compliant {
            key: key("released/app"),
        },
    )
    .await;

    assert_eq!(affordances.get("promote"), None);
}

#[tokio::test]
async fn offers_promoting_a_refused_artefact_since_its_target_judges_it_under_its_own_policy() {
    let affordances = promotable_by(true, refused()).await;

    assert!(affordances.get("promote").is_some(), "{affordances}");
}

/// A refused verdict, as asked while who may waive or promote can be told, or not.
async fn told(may_waive: Option<bool>, may_promote: Option<bool>) -> (StatusCode, Value) {
    let (status, verdicts) = answered(
        (None, None),
        Vec::new(),
        false,
        (may_waive, may_promote),
        vec![placement("released/app")],
        vec![("released/app", refused())],
        DIGEST,
    )
    .await;
    (status, verdicts["verdicts"][0]["affordances"].clone())
}

#[tokio::test]
async fn answers_the_verdict_offering_no_waiver_while_who_may_waive_cannot_be_told() {
    let answer = told(None, Some(true)).await;

    assert_eq!(
        (answer.0, answer.1.get("waive").is_some()),
        (StatusCode::OK, false)
    );
}

#[tokio::test]
async fn answers_the_verdict_offering_no_promotion_while_where_it_may_go_cannot_be_told() {
    let answer = told(Some(true), None).await;

    assert_eq!(
        (answer.0, answer.1.get("promote").is_some()),
        (StatusCode::OK, false)
    );
}

/// The evidence of a compliant verdict in `released/app` judged on `signature`.
async fn signature_judged_on(signature: Option<SignatureStanding>) -> Value {
    signature_judged_on_index(signature, None).await
}

/// The same, the signature that counted being that of the index `signed_index` names.
async fn signature_judged_on_index(
    signature: Option<SignatureStanding>,
    signed_index: Option<String>,
) -> Value {
    let (_, verdicts) = answered(
        (signature, signed_index),
        Vec::new(),
        false,
        (Some(false), Some(false)),
        vec![placement("released/app")],
        vec![(
            "released/app",
            Verdict::Compliant {
                key: key("released/app"),
            },
        )],
        DIGEST,
    )
    .await;
    verdicts["verdicts"][0]["signature"].clone()
}

#[tokio::test]
async fn names_the_trusted_signer_and_that_the_log_only_promised_its_signature() {
    let signature = signature_judged_on(Some(SignatureStanding::Trusted {
        identity: "release".to_owned(),
        issuer: "https://token.actions.githubusercontent.com".to_owned(),
        is_promised_only: true,
    }))
    .await;

    assert_eq!(
        signature,
        json!({
            "standing": "trusted",
            "identity": "release",
            "issuer": "https://token.actions.githubusercontent.com",
            "isPromisedOnly": true,
        })
    );
}

#[tokio::test]
async fn says_why_no_signature_was_trusted() {
    let signature = signature_judged_on(Some(SignatureStanding::Untrusted(
        SignatureShortfall::SignedByUntrusted {
            identity: "a stranger".to_owned(),
            issuer: Some("https://accounts.google.com".to_owned()),
        },
    )))
    .await;

    assert_eq!(
        signature,
        json!({
            "standing": "signed-by-untrusted",
            "identity": "a stranger",
            "issuer": "https://accounts.google.com"
        })
    );
}

#[tokio::test]
async fn names_the_algorithm_not_accepted() {
    let signature = signature_judged_on(Some(SignatureStanding::Untrusted(
        SignatureShortfall::AlgorithmNotAccepted {
            algorithm: "ecdsa-p256".to_owned(),
        },
    )))
    .await;

    assert_eq!(
        signature,
        json!({ "standing": "algorithm-not-accepted", "algorithm": "ecdsa-p256" })
    );
}

#[tokio::test]
async fn names_no_signature_for_a_verdict_judged_on_none() {
    assert_eq!(signature_judged_on(None).await, Value::Null);
}

#[tokio::test]
async fn names_the_index_whose_signature_counted_for_the_artefact() {
    let index = format!("sha256:{}", "bb".repeat(32));
    let signature = signature_judged_on_index(
        Some(SignatureStanding::Trusted {
            identity: "release".to_owned(),
            issuer: "https://token.actions.githubusercontent.com".to_owned(),
            is_promised_only: false,
        }),
        Some(index.clone()),
    )
    .await;

    assert_eq!(
        signature,
        json!({
            "standing": "trusted",
            "identity": "release",
            "issuer": "https://token.actions.githubusercontent.com",
            "isPromisedOnly": false,
            "index": index,
        })
    );
}

const IMAGE: &str = "sha256:9b1d7c5e3f2a4b6c8d0e1f3a5b7c9d1e3f5a7b9c1d3e5f7a9b1c3d5e7f9a1b3c";

fn refused_as_an_image() -> Verdict {
    Verdict::NonCompliant {
        key: key("released/app"),
        denial: Box::new(Denial::mint(
            "known-composition".to_owned(),
            "bob".to_owned(),
            datetime!(2026-12-01 09:00 UTC),
        )),
    }
}

async fn refused_but(attached: impl Attachments + 'static) -> Value {
    let (_, verdicts) = answered_with(
        attached,
        ((None, None), vec![high_finding(None)], true),
        (Some(true), Some(true)),
        vec![placement("released/app")],
        vec![("released/app", refused_as_an_image())],
        DIGEST,
    )
    .await;
    verdicts["verdicts"][0].clone()
}

#[tokio::test]
async fn answers_a_signature_beside_its_image_as_attached_to_it_with_nothing_judged_or_offered() {
    let (manifest, image) = (DIGEST.parse(), IMAGE.parse());
    let beside = Attached(manifest.ok().zip(image.ok()));

    assert_eq!(
        refused_but(beside).await,
        json!({
            "repository": "released/app",
            "verdict": "attached",
            "attachedTo": IMAGE,
            "asOf": { "policyVersion": 7, "advisorySet": 42, "waiverSet": 3 },
            "findings": [],
            "affordances": {},
        })
    );
}

/// A manifest under a signature's tag, not read yet.
struct NotReadYet;

impl Attachments for NotReadYet {
    async fn standing(&self, _: &str, _: &Digest) -> Result<Attachment, AttachmentsUnavailable> {
        Ok(Attachment::NotReadYet)
    }
}

#[tokio::test]
async fn answers_a_manifest_under_a_signature_s_tag_as_pending_until_it_is_read() {
    let verdict = refused_but(NotReadYet).await;

    assert_eq!(
        (&verdict["verdict"], verdict.get("refusal")),
        (&json!("pending"), None)
    );
}

#[tokio::test]
async fn a_verdict_says_how_many_components_were_not_compared_and_stays_as_judged() {
    let compliant = Verdict::Compliant {
        key: key("released/app"),
    };
    let (_, verdicts) = get(
        vec![placement("released/app")],
        vec![("released/app", compliant)],
        DIGEST,
    )
    .await;

    let verdict = &verdicts["verdicts"][0];
    assert_eq!(
        (&verdict["verdict"], &verdict["comparison"]),
        (
            &json!("compliant"),
            &json!({ "components": 101, "uncompared": 40, "uncomparedSystems": ["Go"] })
        )
    );
}

#[tokio::test]
async fn an_artefact_composed_while_it_is_judged_has_its_components_counted() {
    let judging = AgesAsked::default();
    let router = artefact_verdicts_router(ArtefactVerdictsApi::new(
        Readable(vec![placement("team/app")]),
        judging.clone(),
        Attached::default(),
        Waiving(Some(false)),
        Promotable(Some(false)),
        ComposedWhileJudged(judging),
        Session,
    ));
    let request = Request::get(format!("/api/artefacts/{DIGEST}/verdicts"))
        .header(header::COOKIE, SESSION)
        .body(Body::empty())
        .expect("a request");

    let response = router.oneshot(request).await.expect("a response");

    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body");
    let body: Value = serde_json::from_slice(&body).expect("a JSON body");
    assert_eq!(body["verdicts"][0]["comparison"]["components"], json!(1));
}

#[tokio::test]
async fn an_artefact_held_in_two_repositories_has_its_components_counted_once() {
    let counted = FortyUncompared::default();
    let router = artefact_verdicts_router(ArtefactVerdictsApi::new(
        Readable(vec![placement("released/app"), placement("team/app")]),
        AgesAsked::default(),
        Attached::default(),
        Waiving(Some(false)),
        Promotable(Some(false)),
        counted.clone(),
        Session,
    ));
    let request = Request::get(format!("/api/artefacts/{DIGEST}/verdicts"))
        .header(header::COOKIE, SESSION)
        .body(Body::empty())
        .expect("a request");

    let response = router.oneshot(request).await.expect("a response");

    let times_asked = *counted.0.lock().expect("an unpoisoned count");
    assert_eq!((response.status(), times_asked), (StatusCode::OK, 1));
}
