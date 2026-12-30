//! `/api/artefacts/{digest}/waivers`: in each repository the caller may read that holds an
//! artefact, the live waivers granted there that cover one of its findings.

use axum::body::{Body, to_bytes};
use axum::http::request::Builder;
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;
use uuid::Uuid;
use vauban_identity_contract::{Caller, IdentityError, PrincipalId, Sessions};
use vauban_intel::contract::Scoring;
use vauban_intel::contract::{
    AdvisoryRecords, ArtefactFindings, FindingsUnavailable, NamedRecord, PublishedFinding,
};
use vauban_policy::application::port::{Waivers, WaiversError};
use vauban_policy::domain::{Waiver, WaiverScope};
use vauban_policy::infrastructure::http::{ArtefactWaiversApi, artefact_waivers_router};
use vauban_registry::contract::{ArtefactPlacements, Placement, PlacementsError};
use vauban_storage::contract::Digest;

const SESSION: &str = "vauban_session=a-live-session";
const DIGEST: &str = "sha256:4f2a9c0e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e";
const UNHELD: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const ADVISORY: &str = "CVE-2026-1234";
const COMPONENT: &str = "pkg:npm/rxjs@7.8.1";
const GRANTED_AT: OffsetDateTime = datetime!(2026-12-01 09:00 UTC);
const EXPIRES_AT: OffsetDateTime = datetime!(2099-01-01 00:00 UTC);

fn authority(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn placement(n: u128, repository: &str) -> Placement {
    Placement {
        repository: repository.to_owned(),
        authority: authority(n),
        media_type: "application/vnd.oci.image.manifest.v1+json".to_owned(),
        tags: Vec::new(),
        is_released: false,
        pushed_at: GRANTED_AT,
        aged_from: GRANTED_AT,
        package: None,
    }
}

/// What the advisory comes from.
const UPSTREAM: &str = "GHSA-2026-aaaa-bbbb";

fn finding() -> PublishedFinding {
    PublishedFinding {
        advisory: ADVISORY.to_owned(),
        feed: "NVD".to_owned(),
        component: COMPONENT.to_owned(),
        path: "app/node_modules/rxjs/package.json".to_owned(),
        severity: Some("CRITICAL".to_owned()),
        scoring: Scoring::NotScoredYet,
        fixed_version: None,
        is_version_compared: true,
        is_informational: false,
    }
}

/// A waiver of `advisory` over the whole artefact, granted under `authority(n)`.
fn waiver(n: u128, advisory: &str) -> Waiver {
    Waiver {
        id: Uuid::from_u128(100 + n),
        advisory: advisory.to_owned(),
        records: vec![advisory.to_owned()],
        covers_upstream: true,
        scope: WaiverScope::Artefact {
            artefact: DIGEST.to_owned(),
        },
        authority: authority(n),
        justification: "not reachable from the entry point".to_owned(),
        granted_at: GRANTED_AT,
        expires_at: EXPIRES_AT,
    }
}

/// Where the caller may read the artefact: the registry's check, as a double.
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

struct Found(Vec<PublishedFinding>);

impl ArtefactFindings for Found {
    async fn of(&self, _: &str) -> Result<Vec<PublishedFinding>, FindingsUnavailable> {
        Ok(self.0.clone())
    }
    async fn of_among(
        &self,
        _: &[String],
    ) -> Result<std::collections::HashMap<String, Vec<PublishedFinding>>, FindingsUnavailable> {
        unreachable!("a page of artefacts is not judged here")
    }

    async fn matching_of(
        &self,
        _: &str,
    ) -> Result<vauban_intel::contract::Matching, FindingsUnavailable> {
        Ok(vauban_intel::contract::Matching::Settled)
    }

    async fn matching_among(
        &self,
        _: &[String],
    ) -> Result<
        std::collections::HashMap<String, vauban_intel::contract::Matching>,
        FindingsUnavailable,
    > {
        unreachable!("a page of artefacts is not matched here")
    }
}

impl AdvisoryRecords for Found {
    async fn named(&self, _: &str) -> Result<Vec<NamedRecord>, FindingsUnavailable> {
        unreachable!("only a waiver to grant names an advisory")
    }

    async fn recorded(&self, _: &[String]) -> Result<Vec<NamedRecord>, FindingsUnavailable> {
        Ok(vec![NamedRecord {
            id: ADVISORY.to_owned(),
            aliases: Vec::new(),
            upstream: vec![UPSTREAM.to_owned()],
        }])
    }
}

/// The waivers in force, as the test says.
struct Live(Vec<Waiver>);

impl Waivers for Live {
    async fn current_version(&self) -> Result<i64, WaiversError> {
        Ok(1)
    }

    async fn keep(&self, _: &Waiver, _: PrincipalId) -> Result<i64, WaiversError> {
        unreachable!("reading an artefact's waivers grants none")
    }

    async fn revoke(
        &self,
        _: Uuid,
        _: PrincipalId,
        _: OffsetDateTime,
    ) -> Result<i64, WaiversError> {
        unreachable!("reading an artefact's waivers revokes none")
    }

    async fn current(&self, _: OffsetDateTime) -> Result<(i64, Vec<Waiver>), WaiversError> {
        unreachable!("only judging reads the waivers with their version")
    }
    async fn live(&self, _: OffsetDateTime) -> Result<Vec<Waiver>, WaiversError> {
        Ok(self.0.clone())
    }

    async fn lapse(&self, _: OffsetDateTime) -> Result<Vec<Waiver>, WaiversError> {
        unreachable!("reading an artefact's waivers lapses none")
    }

    async fn expiring_within(
        &self,
        _: OffsetDateTime,
        _: Duration,
    ) -> Result<Vec<Waiver>, WaiversError> {
        unreachable!("reading an artefact's waivers surfaces none")
    }
}

struct Session;

impl Sessions for Session {
    async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
        Ok((cookie_header == SESSION)
            .then(|| Caller::unscoped(PrincipalId::from_uuid(Uuid::from_u128(7)))))
    }
}

async fn get(readable: Vec<Placement>, live: Vec<Waiver>, digest: &str) -> (StatusCode, Value) {
    let as_signed_in = Request::get(address(digest)).header(header::COOKIE, SESSION);
    answered(readable, live, as_signed_in).await
}

fn address(digest: &str) -> String {
    format!("/api/artefacts/{digest}/waivers")
}

async fn answered(
    readable: Vec<Placement>,
    live: Vec<Waiver>,
    request: Builder,
) -> (StatusCode, Value) {
    let router = artefact_waivers_router(ArtefactWaiversApi::new(
        Readable(readable),
        Found(vec![finding()]),
        Live(live),
        Session,
    ));
    let request = request.body(Body::empty()).expect("a request");
    let response = router.oneshot(request).await.expect("a response");
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body");
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

#[tokio::test]
async fn answers_in_each_readable_repository_the_live_waivers_covering_its_findings() {
    let answer = get(
        vec![placement(1, "team/app")],
        vec![waiver(1, ADVISORY)],
        DIGEST,
    )
    .await;

    assert_eq!(
        answer,
        (
            StatusCode::OK,
            json!({
                "repositories": [{
                    "repository": "team/app",
                    "waivers": [{
                        "id": Uuid::from_u128(101),
                        "advisory": ADVISORY,
                        "scope": { "kind": "artefact", "artefact": DIGEST },
                        "justification": "not reachable from the entry point",
                        "grantedAt": "2026-12-01T09:00:00Z",
                        "expiresAt": "2099-01-01T00:00:00Z",
                        "covers": [{
                            "component": COMPONENT,
                            "path": "app/node_modules/rxjs/package.json",
                        }],
                    }],
                }],
            })
        )
    );
}

#[tokio::test]
async fn leaves_a_waiver_granted_in_another_repository_out_of_this_one() {
    let (_, waivers) = get(
        vec![placement(1, "team/app"), placement(2, "releases/app")],
        vec![waiver(1, ADVISORY)],
        DIGEST,
    )
    .await;

    assert_eq!(
        waivers["repositories"][1],
        json!({ "repository": "releases/app", "waivers": [] })
    );
}

#[tokio::test]
async fn leaves_out_a_waiver_of_an_advisory_the_artefact_is_not_affected_by() {
    let (_, waivers) = get(
        vec![placement(1, "team/app")],
        vec![waiver(1, "CVE-2026-9999")],
        DIGEST,
    )
    .await;

    assert_eq!(
        waivers,
        json!({ "repositories": [{ "repository": "team/app", "waivers": [] }] })
    );
}

#[tokio::test]
async fn lists_only_the_repositories_the_caller_may_read() {
    let (_, waivers) = get(
        vec![placement(1, "team/app")],
        vec![waiver(1, ADVISORY), waiver(2, ADVISORY)],
        DIGEST,
    )
    .await;

    assert_eq!(
        waivers["repositories"]
            .as_array()
            .map(|repositories| repositories.len()),
        Some(1)
    );
}

#[tokio::test]
async fn answers_an_artefact_the_caller_may_read_nowhere_as_it_answers_an_unknown_one() {
    let unreadable = get(Vec::new(), vec![waiver(1, ADVISORY)], DIGEST).await;
    let unknown = get(
        vec![placement(1, "team/app")],
        vec![waiver(1, ADVISORY)],
        UNHELD,
    )
    .await;

    assert_eq!(unreadable, unknown);
    assert_eq!(unknown.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn answers_the_waiver_of_what_an_advisory_affecting_it_comes_from() {
    let (_, waivers) = get(
        vec![placement(1, "team/app")],
        vec![waiver(1, UPSTREAM)],
        DIGEST,
    )
    .await;

    assert_eq!(
        waivers["repositories"][0]["waivers"][0]["advisory"],
        json!(UPSTREAM)
    );
}

#[tokio::test]
async fn asks_a_visitor_to_sign_in_before_reading_an_artefact_s_waivers() {
    let (status, body) = answered(
        vec![placement(1, "team/app")],
        vec![waiver(1, ADVISORY)],
        Request::get(address(DIGEST)),
    )
    .await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["type"], "urn:vauban:problem:session-required");
}
