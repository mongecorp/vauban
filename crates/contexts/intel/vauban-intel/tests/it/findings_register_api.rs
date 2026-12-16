//! `/api/findings`: the findings register, each advisory with the holdings it reaches, the released
//! among them and those a waiver in force suppresses, a page at a time.

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::macros::datetime;
use tower::ServiceExt;
use uuid::Uuid;
use vauban_identity_contract::{Caller, IdentityError, PrincipalId, Sessions};
use vauban_intel::application::port::{
    AffectedComponent, FeedsAccessError, FindingsAccess, FindingsRegister, FoundAdvisory,
    RegisterCursor, RegisterScope,
};
use vauban_intel::contract::{AdvisorySetUnavailable, CurrentAdvisorySet, FindingsUnavailable};
use vauban_intel::infrastructure::http::{FindingsRegisterApi, findings_register_router};
use vauban_policy_contract::{HeldFinding, WaiversInForce, WaiversInForceUnavailable};
use vauban_registry::contract::{
    ArtefactHoldings, Holding, HoldingsError, ReadableAuthorities, ReadableAuthoritiesUnavailable,
};
use vauban_storage::contract::Digest;

const SESSION: &str = "vauban_session=a-live-session";
const APP: &str = "sha256:4f2a9c0e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e";

fn found(advisory: &str, severity: Option<&str>) -> FoundAdvisory {
    FoundAdvisory {
        feed: "GHSA".to_owned(),
        advisory: advisory.to_owned(),
        severity: severity.map(str::to_owned),
        is_fix_available: true,
        affected: 3,
        released: 2,
    }
}

/// The advisories found, in register order, each affecting `left-pad` in the one artefact.
struct Found(Vec<FoundAdvisory>);

impl FindingsRegister for Found {
    async fn page(
        &self,
        _: &RegisterScope,
        after: Option<&RegisterCursor>,
        limit: usize,
    ) -> Result<Vec<FoundAdvisory>, FindingsUnavailable> {
        Ok(self
            .0
            .iter()
            .filter(|found| after.is_none_or(|after| found.advisory > after.advisory))
            .take(limit)
            .cloned()
            .collect())
    }

    async fn affected(
        &self,
        _: &str,
        _: &str,
    ) -> Result<Vec<AffectedComponent>, FindingsUnavailable> {
        Ok(vec![AffectedComponent {
            digest: APP.to_owned(),
            component: "pkg:npm/left-pad@1.0.0".to_owned(),
        }])
    }
}

/// The artefact is released in two repositories.
struct Released;

impl ArtefactHoldings for Released {
    async fn held(&self, digests: &[Digest]) -> Result<Vec<Holding>, HoldingsError> {
        Ok(digests
            .iter()
            .flat_map(|digest| {
                ["released/app", "released/mirror"].map(|repository| Holding {
                    digest: digest.clone(),
                    repository: repository.to_owned(),
                    authority: Uuid::from_u128(1),
                    is_released: true,
                    pushed_at: datetime!(2026-12-01 09:00 UTC),
                })
            })
            .collect())
    }
}

/// A waiver in force suppresses the advisory in `released/app` only.
struct WaivedInApp;

impl WaiversInForce for WaivedInApp {
    async fn covering(
        &self,
        _: &str,
        held: &[HeldFinding],
        _: OffsetDateTime,
    ) -> Result<Vec<bool>, WaiversInForceUnavailable> {
        Ok(held
            .iter()
            .map(|finding| finding.repository == "released/app")
            .collect())
    }
}

struct Administering(bool);

impl FindingsAccess for Administering {
    async fn may_read(&self, _: &Caller) -> Result<bool, FeedsAccessError> {
        Ok(self.0)
    }
}

/// The caller may read the repository both holdings are under.
struct Readable;

impl ReadableAuthorities for Readable {
    async fn readable(&self, _: &Caller) -> Result<Vec<Uuid>, ReadableAuthoritiesUnavailable> {
        Ok(vec![Uuid::from_u128(1)])
    }
}

/// Advisory set 12, its feeds last refreshed at 11:46.
struct Sets;

impl CurrentAdvisorySet for Sets {
    async fn version(&self) -> Result<i64, AdvisorySetUnavailable> {
        Ok(12)
    }

    async fn refreshed_at(&self) -> Result<Option<OffsetDateTime>, AdvisorySetUnavailable> {
        Ok(Some(datetime!(2026-12-10 11:46 UTC)))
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
    found: Vec<FoundAdvisory>,
    is_administering: bool,
    uri: &str,
    cookie: Option<&str>,
) -> (StatusCode, Value) {
    let router = findings_register_router(FindingsRegisterApi::new(
        Administering(is_administering),
        Readable,
        Found(found),
        Released,
        WaivedInApp,
        Sets,
        Session,
    ));
    let mut request = Request::get(uri);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let response = router
        .oneshot(request.body(Body::empty()).expect("a request"))
        .await
        .expect("a response");
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body");
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

async fn read(found: Vec<FoundAdvisory>, uri: &str) -> Value {
    let (status, body) = get(found, true, uri, Some(SESSION)).await;
    assert_eq!(status, StatusCode::OK);
    body
}

/// 51 advisories, one more than a page holds.
fn a_page_and_one() -> Vec<FoundAdvisory> {
    (0..51)
        .map(|n| found(&format!("GHSA-{n:04}"), Some("HIGH")))
        .collect()
}

#[tokio::test]
async fn answers_each_advisory_with_the_holdings_it_reaches_the_released_and_the_waived() {
    let body = read(
        vec![found("GHSA-7fh5-64p2-3v2j", Some("HIGH"))],
        "/api/findings",
    )
    .await;

    assert_eq!(
        body,
        json!({
            "advisorySet": 12,
            "refreshedAt": "2026-12-10T11:46:00Z",
            "advisories": [{
                "advisory": "GHSA-7fh5-64p2-3v2j",
                "feed": "GHSA",
                "severity": "HIGH",
                "isFixAvailable": true,
                "affectedHoldings": 3,
                "released": 2,
                "waived": 1,
                "links": {
                    "affected": {
                        "method": "GET",
                        "href": "/api/advisories/GHSA-7fh5-64p2-3v2j/affected",
                    },
                },
            }],
        })
    );
}

#[tokio::test]
async fn states_no_severity_where_the_feed_states_none() {
    let body = read(vec![found("GHSA-7fh5-64p2-3v2j", None)], "/api/findings").await;

    assert_eq!(body["advisories"][0].get("severity"), None);
}

#[tokio::test]
async fn offers_the_next_page_after_a_full_one() {
    let body = read(a_page_and_one(), "/api/findings").await;

    assert_eq!(
        (
            body["advisories"].as_array().map(Vec::len),
            body["next"]["method"].clone()
        ),
        (Some(50), json!("GET"))
    );
}

#[tokio::test]
async fn the_next_page_reads_on_after_the_last_advisory_shown() {
    let first = read(a_page_and_one(), "/api/findings").await;
    let next = first["next"]["href"]
        .as_str()
        .expect("a next page")
        .to_owned();

    let second = read(a_page_and_one(), &next).await;

    assert_eq!(second["advisories"][0]["advisory"], json!("GHSA-0050"));
}

#[tokio::test]
async fn asks_for_a_session_without_one() {
    let (status, body) = get(a_page_and_one(), true, "/api/findings", None).await;

    assert_eq!(
        (status, body["type"].clone()),
        (
            StatusCode::UNAUTHORIZED,
            json!("urn:vauban:problem:session-required")
        )
    );
}

#[tokio::test]
async fn answers_whoever_does_not_administer_the_install_with_what_they_may_read() {
    let (status, body) = get(a_page_and_one(), false, "/api/findings", Some(SESSION)).await;

    assert_eq!(
        (status, body["advisories"].as_array().map(Vec::len)),
        (StatusCode::OK, Some(50))
    );
}

#[tokio::test]
async fn offers_whoever_administers_the_install_what_each_advisory_affects() {
    let (_, body) = get(a_page_and_one(), true, "/api/findings", Some(SESSION)).await;

    assert_eq!(
        body["advisories"][0]["links"]["affected"],
        json!({ "method": "GET", "href": "/api/advisories/GHSA-0000/affected" })
    );
}

#[tokio::test]
async fn offers_no_one_else_what_each_advisory_affects() {
    let (_, body) = get(a_page_and_one(), false, "/api/findings", Some(SESSION)).await;

    assert_eq!(body["advisories"][0]["links"], json!({}));
}
