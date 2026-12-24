//! `/api/verdict`: the verdict a pull of a reference, a tag or a digest, from one repository
//! would meet.

use std::collections::HashSet;
use vauban_intel::contract::Scoring;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::macros::datetime;
use tower::ServiceExt;
use uuid::Uuid;
use vauban_identity_contract::{Caller, Identity, IdentityError, PrincipalId, Sessions};
use vauban_intel::contract::{ComparedComponents, Comparison, FindingsUnavailable};
use vauban_policy::application::JudgingError;
use vauban_policy::application::port::{
    ForeseeJudgement, Judgement, WaiverAccess, WaiverAccessError,
};
use vauban_policy::domain::{Denial, Finding, JudgedFinding, Severity, Verdict, VerdictKey};
use vauban_policy::infrastructure::http::{VerdictByReferenceApi, verdict_by_reference_router};
use vauban_registry::contract::{
    Placement, PlacementsError, PromotionTargets, PromotionTargetsError, Pulled, PulledPlacements,
};
use vauban_storage::contract::Digest;

const SESSION: &str = "vauban_session=a-live-session";
const TOKEN: &str = "a-live-token";
const DIGEST: &str = "sha256:4f2a9c0e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e";
const REPOSITORY: &str = "released/app";
const TAG: &str = "1.4.2";

fn placement(repository: &str) -> Placement {
    Placement {
        repository: repository.to_owned(),
        authority: Uuid::from_u128(1),
        media_type: "application/vnd.oci.image.manifest.v1+json".to_owned(),
        tags: vec![TAG.to_owned()],
        is_released: true,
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

fn compliant(repository: &str) -> Verdict {
    Verdict::Compliant {
        key: key(repository),
    }
}

/// What a pull reads where the caller may read it, anonymous read reaching nothing: the
/// registry's resolution, as a double. The first placement is the repository named; policy is
/// enforced in each of them but the ones named in `unenforced`.
struct Held {
    placements: Vec<Placement>,
    unenforced: Vec<&'static str>,
}

impl PulledPlacements for Held {
    async fn pulled(
        &self,
        caller: &Caller,
        repository: &str,
        reference: &str,
    ) -> Result<Option<Pulled>, PlacementsError> {
        let Some(named) = self.placements.first() else {
            return Ok(None);
        };
        let is_named = named.repository == repository
            && (reference == DIGEST || named.tags.iter().any(|tag| tag == reference));
        if caller.principal() == PrincipalId::ANONYMOUS || !is_named {
            return Ok(None);
        }
        let enforced_in = self
            .placements
            .iter()
            .filter(|placement| !self.unenforced.contains(&placement.repository.as_str()))
            .cloned()
            .collect();
        Ok(Some(Pulled {
            digest: DIGEST.parse().expect("a digest"),
            named: named.clone(),
            enforced_in,
        }))
    }
}

/// The repository whose policy refuses every artefact, and a virtual repository whose policy does.
const STRICT: &str = "strict/app";
const STRICT_ALL: &str = "strict/all";

/// Every repository's verdict is compliant, judged on one medium finding, but in [`STRICT`] and
/// [`STRICT_ALL`]. Its composition is recorded while it is judged.
#[derive(Clone, Default)]
struct Foresee {
    is_composed: Arc<AtomicBool>,
}

impl ForeseeJudgement for Foresee {
    async fn foresee_judgement(
        &self,
        repository: &str,
        _: Uuid,
        _: &Digest,
        _: OffsetDateTime,
        _: OffsetDateTime,
    ) -> Result<Judgement, JudgingError> {
        self.is_composed.store(true, Ordering::Relaxed);
        let verdict = if [STRICT, STRICT_ALL].contains(&repository) {
            Verdict::NonCompliant {
                key: key(repository),
                denial: Box::new(Denial::mint(
                    "no-medium".to_owned(),
                    "bob".to_owned(),
                    datetime!(2026-12-01 09:00 UTC),
                )),
            }
        } else {
            compliant(repository)
        };
        Ok(Judgement {
            verdict,
            findings: vec![JudgedFinding {
                finding: Finding {
                    advisory: "CVE-2026-1234".to_owned(),
                    component: "pkg:deb/debian/openssl@3.0.9-1".to_owned(),
                    path: "/var/lib/dpkg/status".to_owned(),
                    severity: Severity::Medium,
                    is_severity_stated: true,
                    is_version_compared: true,
                    scoring: Scoring::NotScoredYet,
                    fixed_version: None,
                },
                waived_by: None,
            }],
            is_kept: false,
            signature: None,
            signed_index: None,
            supplied: None,
            provenance_index: None,
        })
    }
}

/// Nobody may waive, wherever it is asked.
struct NoWaiving;

impl WaiverAccess for NoWaiving {
    async fn may_read(&self, _: &Caller, _: Uuid) -> Result<bool, WaiverAccessError> {
        Ok(true)
    }

    async fn may_waive(&self, _: &Caller, _: Uuid) -> Result<bool, WaiverAccessError> {
        Ok(false)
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
        _: &[Uuid],
    ) -> Result<HashSet<Uuid>, WaiverAccessError> {
        Ok(HashSet::new())
    }
}

/// Nowhere the caller may promote the artefact.
struct NoTarget;

impl PromotionTargets for NoTarget {
    async fn has_target(
        &self,
        _: &Caller,
        _: &Digest,
        _: &str,
    ) -> Result<bool, PromotionTargetsError> {
        Ok(false)
    }
}

/// None of the artefact's nineteen components, compared with an advisory, once it is composed.
struct AllUncompared(Foresee);

impl ComparedComponents for AllUncompared {
    async fn comparison(&self, _: &str) -> Result<Option<Comparison>, FindingsUnavailable> {
        let is_composed = self.0.is_composed.load(Ordering::Relaxed);
        Ok(is_composed.then(|| Comparison {
            components: 19,
            uncompared: 19,
            uncompared_systems: vec!["Wolfi".to_owned()],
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

/// Who a bearer token names: `TOKEN` names principal 8, and identity cannot say for `"down"`.
struct Bearers;

impl Identity for Bearers {
    async fn resolve(&self, bearer: &str) -> Result<Option<Caller>, IdentityError> {
        match bearer {
            TOKEN => Ok(Some(Caller::unscoped(PrincipalId::from_uuid(
                Uuid::from_u128(8),
            )))),
            "down" => Err(IdentityError::Unavailable("identity is down".into())),
            _ => Ok(None),
        }
    }
}

async fn get(held: Vec<Placement>, repository: &str, reference: &str) -> (StatusCode, Value) {
    get_unenforced(held, Vec::new(), repository, reference).await
}

/// As [`get`], with policy enforced in none of `unenforced`.
async fn get_unenforced(
    placements: Vec<Placement>,
    unenforced: Vec<&'static str>,
    repository: &str,
    reference: &str,
) -> (StatusCode, Value) {
    let held = Held {
        placements,
        unenforced,
    };
    asked(held, repository, reference, (header::COOKIE, SESSION)).await
}

async fn get_with(held: Vec<Placement>, bearer: &str) -> (StatusCode, Value) {
    let authorization = format!("Bearer {bearer}");
    let held = Held {
        placements: held,
        unenforced: Vec::new(),
    };
    asked(
        held,
        REPOSITORY,
        TAG,
        (header::AUTHORIZATION, &authorization),
    )
    .await
}

async fn asked(
    held: Held,
    repository: &str,
    reference: &str,
    credential: (header::HeaderName, &str),
) -> (StatusCode, Value) {
    let judging = Foresee::default();
    let router = verdict_by_reference_router(VerdictByReferenceApi::new(
        held,
        judging.clone(),
        crate::attached::Attached::default(),
        NoWaiving,
        NoTarget,
        AllUncompared(judging),
        Session,
        Bearers,
    ));
    let request = Request::get(format!(
        "/api/verdict?repository={repository}&reference={reference}"
    ))
    .header(credential.0, credential.1)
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
async fn answers_the_verdict_a_pull_of_a_tag_from_the_repository_would_meet() {
    let (status, verdict) = get(vec![placement(REPOSITORY)], REPOSITORY, TAG).await;

    assert_eq!(
        (status, verdict),
        (
            StatusCode::OK,
            json!({
                "repository": REPOSITORY,
                "verdict": "compliant",
                "asOf": { "policyVersion": 7, "advisorySet": 42, "waiverSet": 3 },
                "findings": [{
                    "advisory": "CVE-2026-1234",
                    "component": "pkg:deb/debian/openssl@3.0.9-1",
                    "severity": "medium",
                }],
                "comparison": { "components": 19, "uncompared": 19, "uncomparedSystems": ["Wolfi"] },
                "affordances": {},
            })
        )
    );
}

#[tokio::test]
async fn answers_the_same_verdict_by_digest_as_by_tag() {
    let by_tag = get(vec![placement(REPOSITORY)], REPOSITORY, TAG).await;

    let by_digest = get(vec![placement(REPOSITORY)], REPOSITORY, DIGEST).await;

    assert_eq!(by_digest, (StatusCode::OK, by_tag.1));
}

#[tokio::test]
async fn answers_a_problem_for_a_tag_the_repository_does_not_hold() {
    let (status, problem) = get(vec![placement(REPOSITORY)], REPOSITORY, "9.9.9").await;

    assert_eq!(
        (status, problem["type"].clone()),
        (
            StatusCode::NOT_FOUND,
            json!("urn:vauban:problem:artefact-unknown")
        )
    );
}

#[tokio::test]
async fn answers_a_problem_for_a_digest_held_only_in_another_repository() {
    let (status, problem) = get(vec![placement("team/app")], REPOSITORY, DIGEST).await;

    assert_eq!(
        (status, problem["type"].clone()),
        (
            StatusCode::NOT_FOUND,
            json!("urn:vauban:problem:artefact-unknown")
        )
    );
}

#[tokio::test]
async fn answers_a_problem_for_a_reference_the_caller_may_read_nowhere() {
    let (status, problem) = get(Vec::new(), REPOSITORY, DIGEST).await;

    assert_eq!(
        (status, problem["type"].clone()),
        (
            StatusCode::NOT_FOUND,
            json!("urn:vauban:problem:artefact-unknown")
        )
    );
}

#[tokio::test]
async fn answers_a_client_that_presents_a_bearer_token_the_verdict() {
    let (status, verdict) = get_with(vec![placement(REPOSITORY)], TOKEN).await;

    assert_eq!(
        (status, verdict["verdict"].clone()),
        (StatusCode::OK, json!("compliant"))
    );
}

#[tokio::test]
async fn answers_a_bearer_token_that_names_nobody_with_a_problem() {
    let (status, problem) = get_with(vec![placement(REPOSITORY)], "an-expired-token").await;

    assert_eq!(
        (status, problem["type"].clone()),
        (
            StatusCode::UNAUTHORIZED,
            json!("urn:vauban:problem:token-invalid")
        )
    );
}

/// What a token's secret looks like as a client holds it: 32 bytes, URL-safe base64 unpadded.
const A_TOKEN_SECRET: &str = "shaped-like-a-token-secret-and-nothing-more";

#[tokio::test]
async fn tells_a_token_secret_sent_as_the_bearer_to_be_exchanged_at_v2_token_first() {
    let (status, problem) = get_with(vec![placement(REPOSITORY)], A_TOKEN_SECRET).await;

    let detail = problem["detail"].as_str().unwrap_or_default();
    assert_eq!(
        (
            status,
            problem["type"].clone(),
            detail.contains("/v2/token"),
            detail.contains(&A_TOKEN_SECRET[..8])
        ),
        (
            StatusCode::UNAUTHORIZED,
            json!("urn:vauban:problem:token-not-exchanged"),
            true,
            false
        )
    );
}

#[tokio::test]
async fn answers_that_the_verdict_cannot_be_read_while_identity_cannot_say_who_a_token_names() {
    let (status, problem) = get_with(vec![placement(REPOSITORY)], "down").await;

    assert_eq!(
        (status, problem["type"].clone()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            json!("urn:vauban:problem:verdict-unavailable")
        )
    );
}

#[tokio::test]
async fn answers_the_refusal_of_the_member_a_pull_through_a_virtual_repository_is_also_judged_in() {
    let held = vec![placement("all"), placement(STRICT)];

    let (status, verdict) = get(held, "all", TAG).await;

    assert_eq!(
        (status, &verdict["repository"], &verdict["verdict"]),
        (StatusCode::OK, &json!(STRICT), &json!("non-compliant"))
    );
}

#[tokio::test]
async fn answers_the_virtual_repository_s_verdict_when_the_member_also_judging_the_pull_admits_it()
{
    let held = vec![placement("all"), placement(REPOSITORY)];

    let (status, verdict) = get(held, "all", TAG).await;

    assert_eq!(
        (status, &verdict["repository"], &verdict["verdict"]),
        (StatusCode::OK, &json!("all"), &json!("compliant"))
    );
}

#[tokio::test]
async fn answers_the_virtual_repository_s_refusal_before_the_member_s() {
    let held = vec![placement(STRICT), placement(REPOSITORY)];

    let (_, verdict) = get(held, STRICT, TAG).await;

    assert_eq!(verdict["repository"], json!(STRICT));
}

#[tokio::test]
async fn answers_the_member_s_refusal_where_only_the_member_enforces_policy() {
    let held = vec![placement(STRICT_ALL), placement(STRICT)];

    let (_, verdict) = get_unenforced(held, vec![STRICT_ALL], STRICT_ALL, TAG).await;

    assert_eq!(verdict["repository"], json!(STRICT));
}

#[tokio::test]
async fn answers_the_repository_s_own_verdict_where_no_policy_is_enforced() {
    let (_, verdict) = get_unenforced(vec![placement(STRICT)], vec![STRICT], STRICT, TAG).await;

    assert_eq!(
        (&verdict["repository"], &verdict["verdict"]),
        (&json!(STRICT), &json!("non-compliant"))
    );
}
