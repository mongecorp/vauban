//! The install's second-factor policy: required of every local principal, or left to each
//! (VFR-21 amendment V-S, SAD §4.6.7, VADR-027).

use std::net::SocketAddr;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::sync::{Mutex, MutexGuard};
use tower::ServiceExt;
use vauban_identity::application::{
    IdentityStoreError, LocalAuthorisation, SecondFactorPolicy, appoint_install_administrator,
    bootstrap_principal,
};
use vauban_identity::domain::{Password, SessionLifetime, TotpKeyring};
use vauban_identity::infrastructure::audit::PostgresAudit;
use vauban_identity::infrastructure::http::{
    self, SecondFactorPolicyApi, SecondFactorsApi, SessionApi, TrustedProxies,
};
use vauban_identity::infrastructure::passwords::Argon2Passwords;
use vauban_identity::infrastructure::postgres::{
    PostgresGrants, PostgresPasskeyCeremonies, PostgresPasskeys, PostgresPendingSessions,
    PostgresPrincipals, PostgresRecoveryCodes, PostgresSecondFactorPolicy, PostgresSessions,
    PostgresSignInThrottle, PostgresTotpFactors,
};

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const AUDIT_WRITER: &str = "postgres://vauban_audit_writer:audit_pw@localhost:5432/vauban";
const MIGRATION: &str = "postgres://vauban_migration:migration_pw@localhost:5432/vauban";
const KEY: &str = "new=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI";
const ORIGIN: &str = "https://vauban.example";
const PASSWORD: &str = "correct horse battery staple";
const POLICY: &str = "/api/second-factor-policy";

/// The install's one policy, which the tests that change it take turns at.
static INSTALL_POLICY: Mutex<()> = Mutex::const_new(());

async fn connect(variable: &str, local: &str) -> PgPool {
    let url = std::env::var(variable).unwrap_or_else(|_| local.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

struct Install {
    app: Router,
    pool: PgPool,
    audit: PgPool,
    client: SocketAddr,
    _turn: Option<MutexGuard<'static, ()>>,
}

/// An install whose policy is left to each, held until the test ends.
async fn install() -> Install {
    let turn = INSTALL_POLICY.lock().await;
    let pool = connect("DATABASE_URL", APP).await;
    let audit = connect("VAUBAN_AUDIT_DATABASE_URL", AUDIT_WRITER).await;
    sqlx::query("DELETE FROM second_factor_policy")
        .execute(&pool)
        .await
        .unwrap();
    let sessions = SessionApi::new(
        PostgresPrincipals::new(pool.clone()),
        PostgresSessions::new(pool.clone()),
        Argon2Passwords::new(4),
        PostgresSignInThrottle::new(pool.clone()),
        SessionLifetime::default(),
        TrustedProxies::default(),
    );
    let policy = SecondFactorPolicyApi::new(
        PostgresSessions::new(pool.clone()),
        SessionLifetime::default(),
        PostgresSecondFactorPolicy::new(pool.clone()),
        LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
        PostgresAudit::new(audit.clone()),
    );
    Install {
        app: http::router(sessions).merge(http::second_factor_policy_router(policy)),
        pool,
        audit,
        client: a_client_of_its_own(),
        _turn: Some(turn),
    }
}

/// A policy fixed for the test, so that no other test's change reaches it.
struct Fixed {
    is_required: bool,
}

impl SecondFactorPolicy for Fixed {
    async fn is_required(&self) -> Result<bool, IdentityStoreError> {
        Ok(self.is_required)
    }
}

/// An install whose policy is fixed: requiring a second factor of every principal, or not.
async fn install_where_a_second_factor_is(is_required: bool) -> Install {
    let pool = connect("DATABASE_URL", APP).await;
    let audit = connect("VAUBAN_AUDIT_DATABASE_URL", AUDIT_WRITER).await;
    let keyring: TotpKeyring = KEY.parse().unwrap();
    let sessions = SessionApi::new(
        PostgresPrincipals::new(pool.clone()),
        PostgresSessions::new(pool.clone()),
        Argon2Passwords::new(4),
        PostgresSignInThrottle::new(pool.clone()),
        SessionLifetime::default(),
        TrustedProxies::default(),
    )
    .challenging_second_factors(
        PostgresPendingSessions::new(pool.clone()),
        PostgresTotpFactors::new(pool.clone()),
        PostgresPasskeys::new(pool.clone()),
        keyring.clone(),
    )
    .following_second_factor_policy(Fixed { is_required });
    let second_factors = SecondFactorsApi::new(
        PostgresSessions::new(pool.clone()),
        SessionLifetime::default(),
        PostgresTotpFactors::new(pool.clone()),
        keyring,
        PostgresRecoveryCodes::new(pool.clone()),
        PostgresSignInThrottle::new(pool.clone()),
        LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
        PostgresAudit::new(audit.clone()),
    )
    .enrolling_passkeys(
        PostgresPasskeys::new(pool.clone()),
        PostgresPasskeyCeremonies::new(pool.clone()),
        Some(ORIGIN.parse().expect("a valid public URL")),
    );
    Install {
        app: http::router(sessions).merge(http::second_factors_router(second_factors)),
        pool,
        audit,
        client: a_client_of_its_own(),
        _turn: None,
    }
}

/// Ages the principal's pending sessions as the migration role: the application never updates
/// one.
async fn age_pending_sessions(name: &str, age: &str) {
    let pool = connect("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION).await;
    sqlx::query(
        "UPDATE vauban.pending_session SET created_at = now() - $2::interval
         WHERE principal_id = (SELECT id FROM vauban.principal WHERE name = $1)",
    )
    .bind(name)
    .bind(age)
    .execute(&pool)
    .await
    .unwrap();
}

fn a_client_of_its_own() -> SocketAddr {
    let [.., a, b, c, d] = uuid::Uuid::now_v7().as_u128().to_be_bytes();
    let network = std::net::Ipv6Addr::new(
        0xfd02,
        u16::from_be_bytes([a, b]),
        u16::from_be_bytes([c, d]),
        0,
        0,
        0,
        0,
        1,
    );
    SocketAddr::new(network.into(), 40000)
}

async fn principal(install: &Install) -> String {
    let name = format!("sam-{}", uuid::Uuid::now_v7().simple());
    bootstrap_principal(
        &PostgresPrincipals::new(install.pool.clone()),
        &Argon2Passwords::new(1),
        &name.parse().unwrap(),
        &Password::new(PASSWORD.to_owned()),
    )
    .await
    .unwrap();
    name
}

struct Answer {
    status: StatusCode,
    cookie: Option<String>,
    body: Value,
}

async fn send(install: &Install, mut request: Request<Body>) -> Answer {
    request.extensions_mut().insert(ConnectInfo(install.client));
    let response = install.app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .map(|set| set.to_str().unwrap().split(';').next().unwrap().to_owned());
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    Answer {
        status,
        cookie,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

fn request(method: &str, uri: &str, cookie: Option<&str>, body: Option<Value>) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    let body = body.map_or_else(Body::empty, |body| Body::from(body.to_string()));
    builder.body(body).unwrap()
}

async fn sign_in(install: &Install, name: &str) -> Answer {
    let body = json!({ "name": name, "password": PASSWORD });
    send(install, request("POST", "/api/session", None, Some(body))).await
}

async fn signed_in(install: &Install, name: &str) -> String {
    sign_in(install, name)
        .await
        .cookie
        .expect("a session cookie")
}

async fn read_session(install: &Install, cookie: &str) -> Answer {
    send(install, request("GET", "/api/session", Some(cookie), None)).await
}

/// A principal appointed to administer the install, signed in: its name and session.
async fn administrator(install: &Install) -> (String, String) {
    let name = principal(install).await;
    appoint_install_administrator(
        &PostgresPrincipals::new(install.pool.clone()),
        &PostgresGrants::new(install.pool.clone()),
        &name.parse().unwrap(),
    )
    .await
    .unwrap();
    let session = signed_in(install, &name).await;
    (name, session)
}

async fn read_policy(install: &Install, session: &str) -> Answer {
    send(install, request("GET", POLICY, Some(session), None)).await
}

async fn set_policy(install: &Install, session: &str, is_required: bool) -> Answer {
    let body = json!({ "isRequired": is_required });
    send(install, request("PUT", POLICY, Some(session), Some(body))).await
}

#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
struct Audited {
    code: String,
    action: String,
    outcome: String,
}

fn administered(code: &str) -> Audited {
    Audited {
        code: code.to_owned(),
        action: "administer".to_owned(),
        outcome: "permitted".to_owned(),
    }
}

/// What the principal is recorded doing to the install's second-factor policy.
async fn policy_changes_by(install: &Install, name: &str) -> Vec<Audited> {
    let (actor,): (uuid::Uuid,) = sqlx::query_as("SELECT id FROM principal WHERE name = $1")
        .bind(name)
        .fetch_one(&install.pool)
        .await
        .unwrap();
    sqlx::query_as(
        "SELECT code, action, outcome FROM audit_record
         WHERE actor = $1 AND code LIKE 'second_factors_%' ORDER BY recorded_at",
    )
    .bind(actor)
    .fetch_all(&install.audit)
    .await
    .unwrap()
}

#[tokio::test]
async fn an_install_leaves_the_second_factor_to_each_principal_by_default() {
    let install = install().await;
    let (_, administrator) = administrator(&install).await;
    let read = read_policy(&install, &administrator).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    assert_eq!(read.body["isRequired"], false);
}

#[tokio::test]
async fn the_policy_offers_its_administrator_the_change() {
    let install = install().await;
    let (_, administrator) = administrator(&install).await;
    let read = read_policy(&install, &administrator).await;
    assert_eq!(
        read.body["change"],
        json!({ "method": "PUT", "href": POLICY })
    );
}

#[tokio::test]
async fn an_administrator_requires_a_second_factor_of_every_principal() {
    let install = install().await;
    let (_, administrator) = administrator(&install).await;
    let set = set_policy(&install, &administrator, true).await;
    assert_eq!(set.status, StatusCode::NO_CONTENT, "{}", set.body);
    assert_eq!(
        read_policy(&install, &administrator).await.body["isRequired"],
        true
    );
}

#[tokio::test]
async fn an_administrator_leaves_the_second_factor_to_each_again() {
    let install = install().await;
    let (_, administrator) = administrator(&install).await;
    set_policy(&install, &administrator, true).await;
    set_policy(&install, &administrator, false).await;
    assert_eq!(
        read_policy(&install, &administrator).await.body["isRequired"],
        false
    );
}

#[tokio::test]
async fn each_change_of_the_policy_is_audited_against_the_administrators_decision() {
    let install = install().await;
    let (name, administrator) = administrator(&install).await;
    set_policy(&install, &administrator, true).await;
    set_policy(&install, &administrator, false).await;
    assert_eq!(
        policy_changes_by(&install, &name).await,
        [
            administered("second_factors_required"),
            administered("second_factors_left_to_each")
        ]
    );
}

#[tokio::test]
async fn setting_the_policy_it_already_has_records_nothing() {
    let install = install().await;
    let (name, administrator) = administrator(&install).await;
    set_policy(&install, &administrator, false).await;
    assert_eq!(policy_changes_by(&install, &name).await, []);
}

#[tokio::test]
async fn a_principal_not_administering_the_install_cannot_read_the_policy() {
    let install = install().await;
    let name = principal(&install).await;
    let session = signed_in(&install, &name).await;
    let read = read_policy(&install, &session).await;
    assert_eq!(read.status, StatusCode::FORBIDDEN);
    assert_eq!(
        read.body["type"],
        "urn:vauban:problem:not-install-administrator"
    );
}

#[tokio::test]
async fn a_principal_not_administering_the_install_cannot_change_the_policy() {
    let install = install().await;
    let name = principal(&install).await;
    let session = signed_in(&install, &name).await;
    let set = set_policy(&install, &session, true).await;
    assert_eq!(set.status, StatusCode::FORBIDDEN);
    let (_, administrator) = administrator(&install).await;
    assert_eq!(
        read_policy(&install, &administrator).await.body["isRequired"],
        false
    );
}

#[tokio::test]
async fn the_policy_is_refused_without_a_session() {
    let install = install().await;
    let read = send(&install, request("GET", POLICY, None, None)).await;
    assert_eq!(read.status, StatusCode::UNAUTHORIZED);
}

fn enrolment_due(status: StatusCode) -> Value {
    json!({
        "type": "urn:vauban:problem:second-factor-enrolment-required",
        "detail": "Enrol a second factor to finish signing in.",
        "status": status.as_u16(),
        "affordances": {
            "enrolTotp": { "method": "POST", "href": "/api/session/enrolment/totp" },
            "enrolPasskey": { "method": "POST", "href": "/api/session/enrolment/passkey" },
            "signOut": { "method": "DELETE", "href": "/api/session" },
        },
    })
}

#[tokio::test]
async fn a_principal_without_a_factor_is_left_pending_its_enrolment_when_one_is_required() {
    let install = install_where_a_second_factor_is(true).await;
    let name = principal(&install).await;
    let signed_in = sign_in(&install, &name).await;
    assert_eq!(signed_in.status, StatusCode::ACCEPTED, "{}", signed_in.body);
    assert_eq!(signed_in.body, enrolment_due(StatusCode::ACCEPTED));
}

#[tokio::test]
async fn a_session_pending_enrolment_reads_as_what_completes_it() {
    let install = install_where_a_second_factor_is(true).await;
    let name = principal(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let read = read_session(&install, &pending).await;
    assert_eq!(read.status, StatusCode::UNAUTHORIZED);
    assert_eq!(read.body, enrolment_due(StatusCode::UNAUTHORIZED));
}

#[tokio::test]
async fn a_session_pending_enrolment_authorises_nothing() {
    let install = install_where_a_second_factor_is(true).await;
    let name = principal(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let listed = send(
        &install,
        request("GET", "/api/second-factors", Some(&pending), None),
    )
    .await;
    assert_eq!(listed.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_session_pending_enrolment_ends_after_five_minutes() {
    let install = install_where_a_second_factor_is(true).await;
    let name = principal(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    age_pending_sessions(&name, "5 minutes").await;
    let read = read_session(&install, &pending).await;
    assert_eq!(read.body["type"], "urn:vauban:problem:session-required");
}

#[tokio::test]
async fn a_principal_without_a_factor_signs_in_with_its_password_when_it_is_left_to_each() {
    let install = install_where_a_second_factor_is(false).await;
    let name = principal(&install).await;
    let signed_in = sign_in(&install, &name).await;
    assert_eq!(signed_in.status, StatusCode::CREATED, "{}", signed_in.body);
}
