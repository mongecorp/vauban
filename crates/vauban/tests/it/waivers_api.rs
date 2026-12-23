//! `/api/waivers`: the register as each caller may read it, granting where they may waive, and
//! the findings a waiver would suppress before it is granted.

use std::collections::HashMap;
use vauban_intel::contract::Scoring;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use sqlx::PgPool;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;
use uuid::Uuid;
use vauban_identity::application::{Grants, LocalAuthorisation};
use vauban_identity::domain::Grant;
use vauban_identity::infrastructure::postgres::PostgresGrants;
use vauban_identity_contract::{
    Action, Audit, AuditError, AuditEvent, Caller, Decision, IdentityError, PrincipalId, Resource,
    Sessions,
};
use vauban_intel::contract::{
    AdvisoryRecords, ArtefactFindings, FindingsUnavailable, NamedRecord, PublishedFinding,
};
use vauban_policy::application::port::{RepositoryNames, RepositoryNamesError, WaiverAccess};
use vauban_policy::infrastructure::AuthorisedWaiverAccess;
use vauban_policy::infrastructure::http::{WaiversApi, waivers_router};
use vauban_policy::infrastructure::postgres::PostgresWaivers;

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
/// The id people know the advisory by, an alias of the record findings are kept under.
const ADVISORY: &str = "CVE-2026-1234";
const RECORD: &str = "GHSA-2026-aaaa-bbbb";
/// Another id, not a CVE, the same record stands for.
const ALSO: &str = "PYSEC-2026-42";
/// A record standing for two CVEs, so a waiver must name it whole.
const SHARED: &str = "DSA-5800-1";
const SHARED_CVE: &str = "CVE-2026-2222";
const SHARED_ALSO: &str = "CVE-2026-3333";
const UNKNOWN: &str = "CVE-2026-0000";
const OPENSSL: &str = "pkg:deb/debian/openssl@3.0.9-1";
const ZLIB: &str = "pkg:deb/debian/zlib1g@1.3";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// A live session names whoever its cookie names: `vauban_session=<principal uuid>`.
struct Session;

impl Sessions for Session {
    async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
        Ok(cookie_header
            .strip_prefix("vauban_session=")
            .and_then(|principal| principal.parse().ok())
            .map(|principal| Caller::unscoped(PrincipalId::from_uuid(principal))))
    }
}

/// The registry's declared repositories, by authority and name.
struct Declared(Vec<(Uuid, String)>);

impl RepositoryNames for Declared {
    async fn declared(&self) -> Result<Vec<(Uuid, String)>, RepositoryNamesError> {
        Ok(self.0.clone())
    }
}

/// The findings intel keeps, by artefact.
struct Found(HashMap<String, Vec<PublishedFinding>>);

impl ArtefactFindings for Found {
    async fn of(&self, digest: &str) -> Result<Vec<PublishedFinding>, FindingsUnavailable> {
        Ok(self.0.get(digest).cloned().unwrap_or_default())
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
    ) -> Result<HashMap<String, vauban_intel::contract::Matching>, FindingsUnavailable> {
        unreachable!("a page of artefacts is not matched here")
    }
}

impl AdvisoryRecords for Found {
    async fn named(&self, id: &str) -> Result<Vec<NamedRecord>, FindingsUnavailable> {
        Ok(match id {
            ADVISORY | ALSO | RECORD => vec![NamedRecord {
                id: RECORD.to_owned(),
                aliases: vec![ADVISORY.to_owned(), ALSO.to_owned()],
            }],
            SHARED | SHARED_CVE | SHARED_ALSO => vec![NamedRecord {
                id: SHARED.to_owned(),
                aliases: vec![SHARED_CVE.to_owned(), SHARED_ALSO.to_owned()],
            }],
            _ => Vec::new(),
        })
    }
}

struct Unrecorded;

impl Audit for Unrecorded {
    async fn record(&self, _: &Decision, _: AuditEvent) -> Result<(), AuditError> {
        Ok(())
    }
}

fn finding(component: &str, path: &str) -> PublishedFinding {
    PublishedFinding {
        advisory: RECORD.to_owned(),
        feed: "osv".to_owned(),
        component: component.to_owned(),
        path: path.to_owned(),
        severity: Some("HIGH".to_owned()),
        scoring: Scoring::NotScoredYet,
        fixed_version: None,
        is_version_compared: true,
    }
}

/// One repository of its own, an author who may read and waive there, and a stranger.
struct Install {
    app: Router,
    repository: String,
    author: PrincipalId,
    stranger: PrincipalId,
    artefact: String,
}

async fn install() -> Install {
    let pool = pool().await;
    let authority = Uuid::now_v7();
    let repository = format!("waivers/{}", authority.simple());
    let artefact = format!("sha256:{:064x}", Uuid::now_v7().as_u128());
    let author = PrincipalId::from_uuid(Uuid::now_v7());
    let grants = PostgresGrants::new(pool.clone());
    for action in [Action::Read, Action::Waive] {
        let grant = Grant::new(author, action, Resource::repository(authority))
            .expect("read and waive can be granted");
        grants.give(&grant).await.expect("the grant is kept");
    }
    let findings = Found(HashMap::from([(
        artefact.clone(),
        vec![
            finding(OPENSSL, "/var/lib/dpkg/status"),
            finding(ZLIB, "/var/lib/dpkg/status"),
        ],
    )]));
    let api = WaiversApi::new(
        PostgresWaivers::new(pool.clone()),
        AuthorisedWaiverAccess::new(LocalAuthorisation::new(PostgresGrants::new(pool.clone()))),
        Declared(vec![(authority, repository.clone())]),
        findings,
        LocalAuthorisation::new(PostgresGrants::new(pool)),
        Unrecorded,
        Session,
    );
    Install {
        app: waivers_router(api),
        repository,
        author,
        stranger: PrincipalId::from_uuid(Uuid::now_v7()),
        artefact,
    }
}

fn cookie(principal: PrincipalId) -> String {
    format!("vauban_session={}", principal.as_uuid())
}

fn in_days(days: i64) -> String {
    (OffsetDateTime::now_utc() + Duration::days(days))
        .format(&Rfc3339)
        .expect("an instant renders as RFC 3339")
}

impl Install {
    async fn send(
        &self,
        method: Method,
        path: &str,
        as_whom: Option<PrincipalId>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder().method(method).uri(path);
        if let Some(principal) = as_whom {
            request = request.header(header::COOKIE, cookie(principal));
        }
        if body.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        let request = request
            .body(body.map_or_else(Body::empty, |json| Body::from(json.to_string())))
            .expect("a request");
        let response = self.app.clone().oneshot(request).await.expect("a response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("a body");
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    fn artefact_waiver(&self, justification: &str) -> Value {
        json!({
            "advisory": ADVISORY,
            "scope": { "kind": "artefact", "artefact": self.artefact },
            "repository": self.repository,
            "justification": justification,
            "expiresAt": in_days(30),
        })
    }

    async fn granted(&self) -> Value {
        let (status, body) = self
            .send(
                Method::POST,
                "/api/waivers",
                Some(self.author),
                Some(self.artefact_waiver("Not reachable from the service")),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);
        body
    }

    async fn register(&self, as_whom: Option<PrincipalId>) -> Value {
        self.send(Method::GET, "/api/waivers", as_whom, None)
            .await
            .1
    }

    /// The register's waivers granted in this install's repository.
    async fn listed(&self, as_whom: Option<PrincipalId>) -> Vec<Value> {
        self.register(as_whom).await["waivers"]
            .as_array()
            .expect("waivers")
            .iter()
            .filter(|waiver| waiver["repository"] == self.repository.as_str())
            .cloned()
            .collect()
    }
}

#[tokio::test]
async fn grants_a_waiver_in_force_where_the_caller_may_waive() {
    let install = install().await;

    let granted = install.granted().await;

    assert_eq!(
        (granted["standing"].clone(), granted["repository"].clone()),
        (json!("in-force"), json!(install.repository))
    );
}

#[tokio::test]
async fn refuses_a_waiver_without_a_justification() {
    let install = install().await;

    let (status, body) = install
        .send(
            Method::POST,
            "/api/waivers",
            Some(install.author),
            Some(install.artefact_waiver("  ")),
        )
        .await;

    assert_eq!(
        (status, body["type"].clone()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!("urn:vauban:problem:waiver-unjustified")
        )
    );
}

#[tokio::test]
async fn refuses_a_waiver_without_an_expiry() {
    let install = install().await;
    let mut unexpiring = install.artefact_waiver("Not reachable from the service");
    unexpiring
        .as_object_mut()
        .expect("a waiver is an object")
        .remove("expiresAt");

    let (status, _) = install
        .send(
            Method::POST,
            "/api/waivers",
            Some(install.author),
            Some(unexpiring),
        )
        .await;

    assert_eq!(
        (status, install.listed(Some(install.author)).await),
        (StatusCode::UNPROCESSABLE_ENTITY, vec![])
    );
}

#[tokio::test]
async fn refuses_a_waiver_that_outlasts_the_longest_a_waiver_may_last() {
    let install = install().await;
    let mut lasting = install.artefact_waiver("Not reachable from the service");
    lasting["expiresAt"] = json!(in_days(91));

    let (status, body) = install
        .send(
            Method::POST,
            "/api/waivers",
            Some(install.author),
            Some(lasting),
        )
        .await;

    assert_eq!(
        (status, body["type"].clone()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!("urn:vauban:problem:waiver-beyond-cap")
        )
    );
}

#[tokio::test]
async fn refuses_a_waiver_where_the_caller_may_not_waive() {
    let install = install().await;

    let (status, body) = install
        .send(
            Method::POST,
            "/api/waivers",
            Some(install.stranger),
            Some(install.artefact_waiver("Not reachable from the service")),
        )
        .await;

    assert_eq!(
        (status, body["type"].clone()),
        (
            StatusCode::FORBIDDEN,
            json!("urn:vauban:problem:waive-refused")
        )
    );
}

#[tokio::test]
async fn the_register_lists_a_waiver_to_whoever_may_read_its_repository() {
    let install = install().await;
    let granted = install.granted().await;

    let listed = install.listed(Some(install.author)).await;

    assert_eq!(listed, vec![granted]);
}

#[tokio::test]
async fn the_register_hides_a_waiver_from_whoever_may_not_read_its_repository() {
    let install = install().await;
    install.granted().await;

    assert_eq!(
        install.listed(Some(install.stranger)).await,
        Vec::<Value>::new()
    );
}

#[tokio::test]
async fn without_a_session_the_register_shows_only_what_anonymous_read_reaches() {
    let install = install().await;
    install.granted().await;

    assert_eq!(install.listed(None).await, Vec::<Value>::new());
}

#[tokio::test]
async fn offers_granting_where_the_caller_may_waive() {
    let install = install().await;

    let register = install.register(Some(install.author)).await;

    assert_eq!(register["affordances"]["grant"]["method"], "POST");
    assert!(
        register["grantable"]
            .as_array()
            .expect("grantable")
            .contains(&json!(install.repository))
    );
}

#[tokio::test]
async fn offers_no_granting_to_whoever_may_waive_nowhere() {
    let install = install().await;

    let register = install.register(Some(install.stranger)).await;

    assert_eq!(register["affordances"].get("grant"), None);
}

#[tokio::test]
async fn revokes_a_waiver_as_offered_and_keeps_it_registered_as_revoked() {
    let install = install().await;
    let granted = install.granted().await;
    let revoke = granted["revoke"]["href"]
        .as_str()
        .expect("revocation offered");

    let (status, _) = install
        .send(Method::DELETE, revoke, Some(install.author), None)
        .await;

    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        install.listed(Some(install.author)).await[0]["standing"],
        "revoked"
    );
}

#[tokio::test]
async fn counts_the_findings_an_artefact_waiver_would_suppress() {
    let install = install().await;
    let consequence = json!({
        "advisory": ADVISORY,
        "scope": { "kind": "artefact", "artefact": install.artefact },
        "repository": install.repository,
    });

    let (status, body) = install
        .send(
            Method::POST,
            "/api/waiver-consequences",
            Some(install.author),
            Some(consequence),
        )
        .await;

    assert_eq!(
        (status, body["suppressedFindings"].clone()),
        (StatusCode::OK, json!(2))
    );
}

#[tokio::test]
async fn counts_the_findings_a_finding_waiver_would_suppress() {
    let install = install().await;
    let consequence = json!({
        "advisory": ADVISORY,
        "scope": { "kind": "finding", "artefact": install.artefact, "component": OPENSSL },
        "repository": install.repository,
    });

    let (_, body) = install
        .send(
            Method::POST,
            "/api/waiver-consequences",
            Some(install.author),
            Some(consequence),
        )
        .await;

    assert_eq!(body["suppressedFindings"], json!(1));
}

#[tokio::test]
async fn a_repository_waiver_s_review_names_the_records_it_would_cover_without_a_count() {
    let install = install().await;
    let consequence = json!({
        "advisory": ADVISORY,
        "scope": { "kind": "repository", "repository": install.repository },
        "repository": install.repository,
    });

    let (status, body) = install
        .send(
            Method::POST,
            "/api/waiver-consequences",
            Some(install.author),
            Some(consequence),
        )
        .await;

    assert_eq!(
        (status, body),
        (
            StatusCode::OK,
            json!({ "covers": [{ "record": RECORD, "alsoKnownAs": [ADVISORY, ALSO] }] })
        )
    );
}

#[tokio::test]
async fn a_credential_scoped_short_of_waive_is_offered_nowhere_to_grant() {
    let pool = pool().await;
    let authority = Uuid::now_v7();
    let principal = PrincipalId::from_uuid(Uuid::now_v7());
    let grant = Grant::new(principal, Action::Waive, Resource::repository(authority))
        .expect("waive can be granted");
    PostgresGrants::new(pool.clone())
        .give(&grant)
        .await
        .expect("the grant is kept");
    let access = AuthorisedWaiverAccess::new(LocalAuthorisation::new(PostgresGrants::new(pool)));
    let reading_only = Caller::scoped(
        principal,
        vec![(Resource::repository(authority), Action::Read)],
    );

    let unscoped = access.waivable(&Caller::unscoped(principal)).await.unwrap();
    let scoped = access.waivable(&reading_only).await.unwrap();

    assert_eq!((unscoped, scoped), (vec![authority], vec![]));
}

#[tokio::test]
async fn refuses_a_waiver_of_an_advisory_no_feed_knows_with_what_to_do() {
    let install = install().await;
    let unknown = json!({
        "advisory": UNKNOWN,
        "scope": { "kind": "repository", "repository": install.repository },
        "repository": install.repository,
        "justification": "Not reachable from the service",
        "expiresAt": in_days(30),
    });

    let (status, body) = install
        .send(
            Method::POST,
            "/api/waivers",
            Some(install.author),
            Some(unknown),
        )
        .await;

    assert_eq!(
        (status, body["type"].clone(), body["detail"].clone()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!("urn:vauban:problem:waiver-advisory-unknown"),
            json!("No feed knows CVE-2026-0000. Check the id, or wait for the next feed sync.")
        )
    );
}

#[tokio::test]
async fn the_review_of_a_waiver_of_an_advisory_no_feed_knows_says_so() {
    let install = install().await;
    let consequence = json!({
        "advisory": UNKNOWN,
        "scope": { "kind": "artefact", "artefact": install.artefact },
        "repository": install.repository,
    });

    let (status, body) = install
        .send(
            Method::POST,
            "/api/waiver-consequences",
            Some(install.author),
            Some(consequence),
        )
        .await;

    assert_eq!(
        (status, body["type"].clone(), body["detail"].clone()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!("urn:vauban:problem:waiver-advisory-unknown"),
            json!("No feed knows CVE-2026-0000. Check the id, or wait for the next feed sync.")
        )
    );
}

#[tokio::test]
async fn the_review_names_the_records_a_waiver_would_cover_and_every_other_id_they_stand_for() {
    let install = install().await;
    let consequence = json!({
        "advisory": ADVISORY,
        "scope": { "kind": "artefact", "artefact": install.artefact },
        "repository": install.repository,
    });

    let (_, body) = install
        .send(
            Method::POST,
            "/api/waiver-consequences",
            Some(install.author),
            Some(consequence),
        )
        .await;

    assert_eq!(
        body["covers"],
        json!([{ "record": RECORD, "alsoKnownAs": [ADVISORY, ALSO] }])
    );
}

#[tokio::test]
async fn the_review_lists_the_id_asked_for_first_among_the_other_ids() {
    let install = install().await;
    let consequence = json!({
        "advisory": ALSO,
        "scope": { "kind": "artefact", "artefact": install.artefact },
        "repository": install.repository,
    });

    let (_, body) = install
        .send(
            Method::POST,
            "/api/waiver-consequences",
            Some(install.author),
            Some(consequence),
        )
        .await;

    assert_eq!(
        body["covers"],
        json!([{ "record": RECORD, "alsoKnownAs": [ALSO, ADVISORY] }])
    );
}

#[tokio::test]
async fn a_granted_waiver_names_the_records_it_covers() {
    let install = install().await;

    let granted = install.granted().await;

    assert_eq!(granted["records"], json!([RECORD]));
}

#[tokio::test]
async fn refuses_a_waiver_named_by_one_cve_of_a_record_standing_for_several() {
    let install = install().await;
    let one_of_several = json!({
        "advisory": SHARED_CVE,
        "scope": { "kind": "repository", "repository": install.repository },
        "repository": install.repository,
        "justification": "Not reachable from the service",
        "expiresAt": in_days(30),
    });

    let (status, body) = install
        .send(
            Method::POST,
            "/api/waivers",
            Some(install.author),
            Some(one_of_several),
        )
        .await;

    assert_eq!(
        (status, body["type"].clone(), body["detail"].clone()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!("urn:vauban:problem:waiver-advisory-shared"),
            json!(
                "CVE-2026-2222 is kept under DSA-5800-1, which also stands for CVE-2026-3333. \
                 Waive DSA-5800-1 to accept them all."
            )
        )
    );
}

#[tokio::test]
async fn the_review_of_a_waiver_named_by_one_cve_of_a_record_standing_for_several_refuses_it() {
    let install = install().await;
    let consequence = json!({
        "advisory": SHARED_CVE,
        "scope": { "kind": "artefact", "artefact": install.artefact },
        "repository": install.repository,
    });

    let (status, body) = install
        .send(
            Method::POST,
            "/api/waiver-consequences",
            Some(install.author),
            Some(consequence),
        )
        .await;

    assert_eq!(
        (status, body["type"].clone()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!("urn:vauban:problem:waiver-advisory-shared")
        )
    );
}

#[tokio::test]
async fn grants_a_waiver_named_by_the_record_standing_for_several_cves() {
    let install = install().await;
    let whole = json!({
        "advisory": SHARED,
        "scope": { "kind": "repository", "repository": install.repository },
        "repository": install.repository,
        "justification": "Not reachable from the service",
        "expiresAt": in_days(30),
    });

    let (status, body) = install
        .send(
            Method::POST,
            "/api/waivers",
            Some(install.author),
            Some(whole),
        )
        .await;

    assert_eq!(
        (status, body["records"].clone()),
        (StatusCode::CREATED, json!([SHARED]))
    );
}

#[tokio::test]
async fn the_review_of_a_waiver_named_by_a_record_standing_for_several_cves_lists_them_all() {
    let install = install().await;
    let consequence = json!({
        "advisory": SHARED,
        "scope": { "kind": "artefact", "artefact": install.artefact },
        "repository": install.repository,
    });

    let (_, body) = install
        .send(
            Method::POST,
            "/api/waiver-consequences",
            Some(install.author),
            Some(consequence),
        )
        .await;

    assert_eq!(
        body["covers"],
        json!([{ "record": SHARED, "alsoKnownAs": [SHARED_CVE, SHARED_ALSO] }])
    );
}
