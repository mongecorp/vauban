//! The install's second-factor policy: required of every local principal, or left to each.

#[allow(dead_code)]
use crate::support;

use std::net::SocketAddr;
use std::time::{Duration, SystemTime};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use sqlx::PgPool;
use support::SoftPasskey;
use tokio::sync::{Mutex, MutexGuard};
use tower::ServiceExt;
use vauban_identity::application::{
    IdentityStoreError, LocalAuthorisation, SecondFactorPolicy, appoint_install_administrator,
    bootstrap_principal, require_second_factors_from_install,
};
use vauban_identity::domain::{Password, SessionLifetime, TimeStep, TotpKeyring, TotpSecret};
use vauban_identity::infrastructure::audit::PostgresAudit;
use vauban_identity::infrastructure::http::{
    self, EnrolmentApi, InvitationsApi, PasskeySignInApi, SecondFactorPolicyApi, SecondFactorsApi,
    SessionApi, TrustedProxies,
};
use vauban_identity::infrastructure::passwords::Argon2Passwords;
use vauban_identity::infrastructure::postgres::{
    PostgresGrants, PostgresInvitations, PostgresPasskeyCeremonies, PostgresPasskeys,
    PostgresPendingSessions, PostgresPrincipals, PostgresRecoveryCodes, PostgresSecondFactorPolicy,
    PostgresSessions, PostgresSignInThrottle, PostgresTotpFactors,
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
    _turn: Option<PolicyTurn>,
}

/// A test's turn at the install's one policy, which it leaves undecided.
struct PolicyTurn(#[allow(dead_code)] MutexGuard<'static, ()>);

impl Drop for PolicyTurn {
    fn drop(&mut self) {
        std::thread::spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a runtime to forget the policy in")
                .block_on(forget_the_policy());
        })
        .join()
        .expect("the policy is forgotten");
    }
}

/// Leaves the policy undecided, as the migration role: the application never deletes it.
async fn forget_the_policy() {
    let pool = connect("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION).await;
    sqlx::query("DELETE FROM vauban.second_factor_policy")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM vauban.second_factor_policy_decision")
        .execute(&pool)
        .await
        .unwrap();
}

/// An install whose policy nobody has decided yet, held until the test ends.
async fn install() -> Install {
    let turn = PolicyTurn(INSTALL_POLICY.lock().await);
    forget_the_policy().await;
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
    .following_second_factor_policy(PostgresSecondFactorPolicy::new(pool.clone()));
    let enrolment = EnrolmentApi::new(
        PostgresPendingSessions::new(pool.clone()),
        PostgresSessions::new(pool.clone()),
        PostgresSignInThrottle::new(pool.clone()),
        PostgresTotpFactors::new(pool.clone()),
        keyring,
        PostgresPasskeys::new(pool.clone()),
        LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
        PostgresAudit::new(audit.clone()),
    );
    let policy = SecondFactorPolicyApi::new(
        PostgresSessions::new(pool.clone()),
        SessionLifetime::default(),
        PostgresSecondFactorPolicy::new(pool.clone()),
        LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
        PostgresAudit::new(audit.clone()),
    );
    Install {
        app: crate::as_assembled(
            http::router(sessions)
                .merge(http::enrolment_router(enrolment))
                .merge(http::second_factor_policy_router(policy)),
        ),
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
    let enrolment = EnrolmentApi::new(
        PostgresPendingSessions::new(pool.clone()),
        PostgresSessions::new(pool.clone()),
        PostgresSignInThrottle::new(pool.clone()),
        PostgresTotpFactors::new(pool.clone()),
        keyring.clone(),
        PostgresPasskeys::new(pool.clone()),
        LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
        PostgresAudit::new(audit.clone()),
    )
    .enrolling_passkeys(
        PostgresPasskeyCeremonies::new(pool.clone()),
        Some(ORIGIN.parse().expect("a valid public URL")),
    );
    let invitations = InvitationsApi::new(
        PostgresSessions::new(pool.clone()),
        SessionLifetime::default(),
        PostgresInvitations::new(pool.clone()),
        Argon2Passwords::new(4),
        PostgresSignInThrottle::new(pool.clone()),
        LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
        PostgresAudit::new(audit.clone()),
        TrustedProxies::default(),
    )
    .following_second_factor_policy(
        PostgresPendingSessions::new(pool.clone()),
        Fixed { is_required },
    );
    let passkey_sign_in = PasskeySignInApi::new(
        PostgresPendingSessions::new(pool.clone()),
        PostgresSessions::new(pool.clone()),
        PostgresSignInThrottle::new(pool.clone()),
        PostgresPasskeys::new(pool.clone()),
        PostgresPasskeyCeremonies::new(pool.clone()),
        Some(ORIGIN.parse().expect("a valid public URL")),
        LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
        PostgresAudit::new(audit.clone()),
    );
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
    )
    .following_second_factor_policy(Fixed { is_required });
    Install {
        app: crate::as_assembled(
            http::router(sessions)
                .merge(http::enrolment_router(enrolment))
                .merge(http::invitations_router(invitations))
                .merge(http::passkey_sign_in_router(passkey_sign_in))
                .merge(http::second_factors_router(second_factors)),
        ),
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
    cache_control: Option<String>,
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
    let cache_control = response
        .headers()
        .get(header::CACHE_CONTROL)
        .map(|value| value.to_str().unwrap().to_owned());
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    Answer {
        status,
        cookie,
        cache_control,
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

fn code_of(secret: &str, now: SystemTime) -> String {
    let bytes = totp_rs::Secret::try_from_base32(secret)
        .unwrap()
        .as_bytes()
        .to_vec();
    TotpSecret::from_bytes(bytes).code_at(TimeStep::at(now))
}

fn code_for_the_step_after(secret: &str, now: SystemTime) -> String {
    code_of(secret, now + Duration::from_secs(30))
}

/// A TOTP factor awaiting its first code: its secret, and where to confirm it.
struct Awaiting {
    secret: String,
    confirm: String,
}

async fn begin_totp_enrolment(install: &Install, pending: &str) -> Answer {
    send(
        install,
        request("POST", "/api/session/enrolment/totp", Some(pending), None),
    )
    .await
}

async fn awaiting_totp(install: &Install, pending: &str) -> Awaiting {
    let begun = begin_totp_enrolment(install, pending).await;
    assert_eq!(begun.status, StatusCode::CREATED, "{}", begun.body);
    Awaiting {
        secret: begun.body["secret"].as_str().unwrap().to_owned(),
        confirm: begun.body["confirm"]["href"].as_str().unwrap().to_owned(),
    }
}

async fn confirm(install: &Install, pending: &str, awaiting: &Awaiting, code: &str) -> Answer {
    let body = json!({ "code": code });
    send(
        install,
        request("POST", &awaiting.confirm, Some(pending), Some(body)),
    )
    .await
}

/// Signs in pending enrolment and enrols a TOTP factor: the session it completed, and the
/// factor's secret.
async fn enrolled_by_totp(install: &Install, name: &str) -> (Answer, String) {
    let pending = sign_in(install, name).await.cookie.unwrap();
    let awaiting = awaiting_totp(install, &pending).await;
    let code = code_of(&awaiting.secret, SystemTime::now());
    (
        confirm(install, &pending, &awaiting, &code).await,
        awaiting.secret,
    )
}

#[tokio::test]
async fn enrolling_a_one_time_code_completes_the_session_pending_it() {
    let install = install_where_a_second_factor_is(true).await;
    let name = principal(&install).await;
    let (completed, _) = enrolled_by_totp(&install, &name).await;
    assert_eq!(completed.status, StatusCode::CREATED, "{}", completed.body);
    assert_eq!(completed.body["principal"]["name"], name.as_str());
    let session = completed.cookie.unwrap();
    assert_eq!(
        read_session(&install, &session).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn enrolling_a_one_time_code_issues_ten_recovery_codes_shown_this_once() {
    let install = install_where_a_second_factor_is(true).await;
    let name = principal(&install).await;
    let (completed, _) = enrolled_by_totp(&install, &name).await;
    assert_eq!(
        completed.body["recoveryCodes"].as_array().unwrap().len(),
        10
    );
    let session = completed.cookie.unwrap();
    assert_eq!(
        listed_factors(&install, &session).await["recoveryCodesLeft"],
        10
    );
}

#[tokio::test]
async fn the_enrolment_shows_the_secret_and_where_to_confirm_it() {
    let install = install_where_a_second_factor_is(true).await;
    let name = principal(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let begun = begin_totp_enrolment(&install, &pending).await;
    let id = begun.body["id"].as_str().unwrap();
    assert!(
        begun.body["uri"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/")
    );
    assert_eq!(
        begun.body["confirm"],
        json!({
            "method": "POST",
            "href": format!("/api/session/enrolment/totp/{id}/confirmation"),
        })
    );
}

#[tokio::test]
async fn completing_by_enrolment_ends_the_pending_session() {
    let install = install_where_a_second_factor_is(true).await;
    let name = principal(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let awaiting = awaiting_totp(&install, &pending).await;
    let code = code_of(&awaiting.secret, SystemTime::now());
    confirm(&install, &pending, &awaiting, &code).await;
    let read = read_session(&install, &pending).await;
    assert_eq!(read.body["type"], "urn:vauban:problem:session-required");
}

#[tokio::test]
async fn a_session_completed_by_enrolment_has_just_proven_its_second_factor() {
    let install = install_where_a_second_factor_is(true).await;
    let name = principal(&install).await;
    let (completed, _) = enrolled_by_totp(&install, &name).await;
    let session = completed.cookie.unwrap();
    let issued = send(
        &install,
        request(
            "POST",
            "/api/second-factors/recovery-codes",
            Some(&session),
            None,
        ),
    )
    .await;
    assert_eq!(issued.status, StatusCode::CREATED, "{}", issued.body);
}

#[tokio::test]
async fn a_wrong_code_leaves_the_session_pending_enrolment() {
    let install = install_where_a_second_factor_is(true).await;
    let name = principal(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let awaiting = awaiting_totp(&install, &pending).await;
    let refused = confirm(&install, &pending, &awaiting, "000000").await;
    assert_eq!(
        refused.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        refused.body
    );
    assert_eq!(refused.body["type"], "urn:vauban:problem:totp-code-wrong");
    let read = read_session(&install, &pending).await;
    assert_eq!(read.body, enrolment_due(StatusCode::UNAUTHORIZED));
}

#[tokio::test]
async fn after_five_wrong_codes_the_enrolment_waits_and_its_pending_session_ends() {
    let install = install_where_a_second_factor_is(true).await;
    let name = principal(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let awaiting = awaiting_totp(&install, &pending).await;
    for _ in 0..5 {
        confirm(&install, &pending, &awaiting, "000000").await;
    }
    let code = code_of(&awaiting.secret, SystemTime::now());
    let throttled = confirm(&install, &pending, &awaiting, &code).await;
    assert_eq!(throttled.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        throttled.body["type"],
        "urn:vauban:problem:sign-in-throttled"
    );
    let read = read_session(&install, &pending).await;
    assert_eq!(read.body["type"], "urn:vauban:problem:session-required");
}

#[tokio::test]
async fn enrolment_is_refused_without_a_pending_session() {
    let install = install_where_a_second_factor_is(true).await;
    let refused = send(
        &install,
        request("POST", "/api/session/enrolment/totp", None, None),
    )
    .await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert_eq!(refused.body["type"], "urn:vauban:problem:session-required");
}

#[tokio::test]
async fn enrolment_is_refused_to_a_live_session() {
    let install = install_where_a_second_factor_is(false).await;
    let name = principal(&install).await;
    let session = signed_in(&install, &name).await;
    let refused = begin_totp_enrolment(&install, &session).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn once_enrolled_the_principal_proves_its_factor_at_the_next_sign_in() {
    let install = install_where_a_second_factor_is(true).await;
    let name = principal(&install).await;
    enrolled_by_totp(&install, &name).await;
    let signed_in = sign_in(&install, &name).await;
    assert_eq!(signed_in.status, StatusCode::ACCEPTED);
    assert_eq!(
        signed_in.body["type"],
        "urn:vauban:problem:second-factor-required"
    );
}

#[tokio::test]
async fn a_session_pending_a_factor_its_principal_holds_cannot_enrol_another() {
    let install = install_where_a_second_factor_is(true).await;
    let name = principal(&install).await;
    enrolled_by_totp(&install, &name).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let refused = begin_totp_enrolment(&install, &pending).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    assert_eq!(
        refused.body["type"],
        "urn:vauban:problem:second-factor-held"
    );
}

#[tokio::test]
async fn a_factor_enrolled_elsewhere_meanwhile_stops_the_pending_enrolment() {
    let install = install_where_a_second_factor_is(true).await;
    let name = principal(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let awaiting = awaiting_totp(&install, &pending).await;
    enrolled_by_totp(&install, &name).await;
    let code = code_for_the_step_after(&awaiting.secret, SystemTime::now());
    let refused = confirm(&install, &pending, &awaiting, &code).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
}

async fn begin_passkey_enrolment(install: &Install, pending: &str) -> Answer {
    send(
        install,
        request(
            "POST",
            "/api/session/enrolment/passkey",
            Some(pending),
            None,
        ),
    )
    .await
}

async fn finish_passkey_enrolment(install: &Install, pending: &str, answer: Value) -> Answer {
    send(
        install,
        request(
            "POST",
            "/api/session/enrolment/passkey/registration",
            Some(pending),
            Some(answer),
        ),
    )
    .await
}

/// Registers the passkey from the pending session, as a browser at `origin` would answer.
async fn register_from(
    install: &Install,
    pending: &str,
    passkey: &SoftPasskey,
    origin: &str,
) -> Answer {
    let begun = begin_passkey_enrolment(install, pending).await;
    assert_eq!(begun.status, StatusCode::OK, "{}", begun.body);
    let answer = passkey.register(&begun.body["options"], origin);
    finish_passkey_enrolment(install, pending, answer).await
}

#[tokio::test]
async fn enrolling_a_passkey_completes_the_session_pending_it() {
    let install = install_where_a_second_factor_is(true).await;
    let name = principal(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let completed = register_from(&install, &pending, &SoftPasskey::counting(), ORIGIN).await;
    assert_eq!(completed.status, StatusCode::CREATED, "{}", completed.body);
    assert_eq!(completed.body["principal"]["name"], name.as_str());
    let session = completed.cookie.unwrap();
    assert_eq!(
        read_session(&install, &session).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn enrolling_a_passkey_issues_ten_recovery_codes_shown_this_once() {
    let install = install_where_a_second_factor_is(true).await;
    let name = principal(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let completed = register_from(&install, &pending, &SoftPasskey::counting(), ORIGIN).await;
    assert_eq!(
        completed.body["recoveryCodes"].as_array().unwrap().len(),
        10
    );
    let session = completed.cookie.unwrap();
    assert_eq!(
        listed_factors(&install, &session).await["recoveryCodesLeft"],
        10
    );
}

#[tokio::test]
async fn two_first_factors_enrolled_at_once_at_sign_in_complete_one_session_alone() {
    let install = install_where_a_second_factor_is(true).await;
    let name = principal(&install).await;
    let by_code = sign_in(&install, &name).await.cookie.unwrap();
    let by_passkey = sign_in(&install, &name).await.cookie.unwrap();
    let awaiting = awaiting_totp(&install, &by_code).await;
    let code = code_of(&awaiting.secret, SystemTime::now());
    let begun = begin_passkey_enrolment(&install, &by_passkey).await;
    let credential = SoftPasskey::counting().register(&begun.body["options"], ORIGIN);

    let (confirmed, finished) = tokio::join!(
        confirm(&install, &by_code, &awaiting, &code),
        finish_passkey_enrolment(&install, &by_passkey, credential)
    );

    let mut statuses = [confirmed.status, finished.status];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::CREATED, StatusCode::FORBIDDEN]);
}

#[tokio::test]
async fn a_session_completed_by_enrolment_shows_its_recovery_codes_in_an_answer_never_stored() {
    let install = install_where_a_second_factor_is(true).await;
    let (completed, _) = enrolled_by_totp(&install, &principal(&install).await).await;
    assert_eq!(completed.cache_control.as_deref(), Some("no-store"));
}

#[tokio::test]
async fn an_answer_showing_an_authenticator_s_setup_key_at_sign_in_is_never_stored() {
    let install = install_where_a_second_factor_is(true).await;
    let name = principal(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();

    let begun = begin_totp_enrolment(&install, &pending).await;

    assert!(begun.body["secret"].is_string());
    assert_eq!(begun.cache_control.as_deref(), Some("no-store"));
}

#[tokio::test]
async fn the_passkey_registration_says_where_to_answer() {
    let install = install_where_a_second_factor_is(true).await;
    let name = principal(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let begun = begin_passkey_enrolment(&install, &pending).await;
    assert_eq!(
        begun.body["finish"],
        json!({ "method": "POST", "href": "/api/session/enrolment/passkey/registration" })
    );
}

#[tokio::test]
async fn once_a_passkey_is_enrolled_the_next_sign_in_asks_for_it() {
    let install = install_where_a_second_factor_is(true).await;
    let name = principal(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    register_from(&install, &pending, &SoftPasskey::counting(), ORIGIN).await;
    let signed_in = sign_in(&install, &name).await;
    assert_eq!(
        signed_in.body["type"],
        "urn:vauban:problem:second-factor-required"
    );
    assert!(signed_in.body["affordances"]["usePasskey"].is_object());
}

#[tokio::test]
async fn a_passkey_answering_for_another_site_leaves_the_session_pending_enrolment() {
    let install = install_where_a_second_factor_is(true).await;
    let name = principal(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let passkey = SoftPasskey::counting();
    let refused = register_from(&install, &pending, &passkey, "https://elsewhere.example").await;
    assert_eq!(
        refused.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        refused.body
    );
    let read = read_session(&install, &pending).await;
    assert_eq!(read.body, enrolment_due(StatusCode::UNAUTHORIZED));
}

#[tokio::test]
async fn after_five_refused_answers_the_passkey_enrolment_waits() {
    let install = install_where_a_second_factor_is(true).await;
    let name = principal(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let passkey = SoftPasskey::counting();
    for _ in 0..5 {
        register_from(&install, &pending, &passkey, "https://elsewhere.example").await;
    }
    let begun = begin_passkey_enrolment(&install, &pending).await;
    let answer = passkey.register(&begun.body["options"], ORIGIN);
    let throttled = finish_passkey_enrolment(&install, &pending, answer).await;
    assert_eq!(throttled.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn a_session_pending_a_factor_its_principal_holds_cannot_enrol_a_passkey() {
    let install = install_where_a_second_factor_is(true).await;
    let name = principal(&install).await;
    enrolled_by_totp(&install, &name).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let refused = begin_passkey_enrolment(&install, &pending).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    assert_eq!(
        refused.body["type"],
        "urn:vauban:problem:second-factor-held"
    );
}

#[tokio::test]
async fn a_factor_enrolled_elsewhere_meanwhile_stops_the_pending_passkey_enrolment() {
    let install = install_where_a_second_factor_is(true).await;
    let name = principal(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let begun = begin_passkey_enrolment(&install, &pending).await;
    enrolled_by_totp(&install, &name).await;
    let answer = SoftPasskey::counting().register(&begun.body["options"], ORIGIN);
    let refused = finish_passkey_enrolment(&install, &pending, answer).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
}

#[tokio::test]
async fn the_bootstrap_principal_is_held_to_the_policy_at_its_first_sign_in() {
    let install = install_where_a_second_factor_is(true).await;
    let operator = format!("operator-{}", uuid::Uuid::now_v7().simple());
    bootstrap_principal(
        &PostgresPrincipals::new(install.pool.clone()),
        &Argon2Passwords::new(1),
        &operator.parse().unwrap(),
        &Password::new(PASSWORD.to_owned()),
    )
    .await
    .unwrap();
    appoint_install_administrator(
        &PostgresPrincipals::new(install.pool.clone()),
        &PostgresGrants::new(install.pool.clone()),
        &operator.parse().unwrap(),
    )
    .await
    .unwrap();
    let first = sign_in(&install, &operator).await;
    assert_eq!(first.body, enrolment_due(StatusCode::ACCEPTED));
}

/// Invites a person, as an administrator who enrolled its factor; answers the invitation's secret.
async fn invitation(install: &Install) -> String {
    let administrator = principal(install).await;
    appoint_install_administrator(
        &PostgresPrincipals::new(install.pool.clone()),
        &PostgresGrants::new(install.pool.clone()),
        &administrator.parse().unwrap(),
    )
    .await
    .unwrap();
    let (completed, _) = enrolled_by_totp(install, &administrator).await;
    let session = completed.cookie.unwrap();
    let name = format!("robin-{}", uuid::Uuid::now_v7().simple());
    let body = json!({ "name": name });
    let issued = send(
        install,
        request("POST", "/api/invitations", Some(&session), Some(body)),
    )
    .await;
    assert_eq!(issued.status, StatusCode::CREATED, "{}", issued.body);
    issued.body["secret"].as_str().unwrap().to_owned()
}

async fn accept(install: &Install, secret: &str) -> Answer {
    let body = json!({ "secret": secret, "password": "a meadow of quiet copper lanterns" });
    send(
        install,
        request("POST", "/api/invitation-acceptances", None, Some(body)),
    )
    .await
}

#[tokio::test]
async fn accepting_an_invitation_leaves_the_session_pending_enrolment_when_one_is_required() {
    let install = install_where_a_second_factor_is(true).await;
    let secret = invitation(&install).await;
    let accepted = accept(&install, &secret).await;
    assert_eq!(accepted.status, StatusCode::ACCEPTED, "{}", accepted.body);
    assert_eq!(accepted.body, enrolment_due(StatusCode::ACCEPTED));
    let pending = accepted.cookie.unwrap();
    assert_eq!(
        read_session(&install, &pending).await.body,
        enrolment_due(StatusCode::UNAUTHORIZED)
    );
}

#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
struct OwnCredentialsWritten {
    code: String,
    action: String,
    outcome: String,
    actor_is_the_principal: bool,
}

/// What is recorded about the principal's own credentials.
async fn own_credentials_of(install: &Install, name: &str) -> Vec<OwnCredentialsWritten> {
    let (principal,): (uuid::Uuid,) = sqlx::query_as("SELECT id FROM principal WHERE name = $1")
        .bind(name)
        .fetch_one(&install.pool)
        .await
        .unwrap();
    sqlx::query_as(
        "SELECT code, action, outcome, actor = principal AS actor_is_the_principal
         FROM audit_record WHERE principal = $1 AND repository IS NULL ORDER BY recorded_at",
    )
    .bind(principal)
    .fetch_all(&install.audit)
    .await
    .unwrap()
}

fn written_by_itself(code: &str) -> OwnCredentialsWritten {
    OwnCredentialsWritten {
        code: code.to_owned(),
        action: "write".to_owned(),
        outcome: "permitted".to_owned(),
        actor_is_the_principal: true,
    }
}

#[tokio::test]
async fn a_code_enrolled_from_a_pending_session_is_audited_as_the_principal_writing_its_own() {
    let install = install_where_a_second_factor_is(true).await;
    let name = principal(&install).await;
    enrolled_by_totp(&install, &name).await;
    assert_eq!(
        own_credentials_of(&install, &name).await,
        [
            written_by_itself("totp_enrolled"),
            written_by_itself("recovery_codes_issued")
        ]
    );
}

#[tokio::test]
async fn a_passkey_enrolled_from_a_pending_session_is_audited_as_the_principal_writing_its_own() {
    let install = install_where_a_second_factor_is(true).await;
    let name = principal(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    register_from(&install, &pending, &SoftPasskey::counting(), ORIGIN).await;
    assert_eq!(
        own_credentials_of(&install, &name).await,
        [
            written_by_itself("passkey_enrolled"),
            written_by_itself("recovery_codes_issued")
        ]
    );
}

async fn listed_factors(install: &Install, session: &str) -> Value {
    send(
        install,
        request("GET", "/api/second-factors", Some(session), None),
    )
    .await
    .body
}

/// Follows a removal the factor list offers, with a body when a proof is given.
async fn remove(install: &Install, session: &str, removal: &Value, body: Option<Value>) -> Answer {
    let href = removal["href"].as_str().unwrap();
    send(install, request("DELETE", href, Some(session), body)).await
}

/// Enrols a passkey from a live session whose second step is fresh.
async fn enrol_passkey_beside(install: &Install, session: &str, passkey: &SoftPasskey) -> Answer {
    let begun = send(
        install,
        request("POST", "/api/second-factors/passkeys", Some(session), None),
    )
    .await;
    assert_eq!(begun.status, StatusCode::OK, "{}", begun.body);
    let answer = passkey.register(&begun.body["options"], ORIGIN);
    let finish = begun.body["finish"]["href"].as_str().unwrap();
    send(
        install,
        request("POST", finish, Some(session), Some(answer)),
    )
    .await
}

#[tokio::test]
async fn removing_the_last_code_is_refused_while_a_second_factor_is_required() {
    let install = install_where_a_second_factor_is(true).await;
    let name = principal(&install).await;
    let session = enrolled_by_totp(&install, &name).await.0.cookie.unwrap();
    let removal = listed_factors(&install, &session).await["totp"][0]["remove"].clone();
    let refused = remove(&install, &session, &removal, None).await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_eq!(
        refused.body["type"],
        "urn:vauban:problem:last-second-factor"
    );
    assert_eq!(
        listed_factors(&install, &session).await["totp"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn removing_the_last_passkey_is_refused_while_a_second_factor_is_required() {
    let install = install_where_a_second_factor_is(true).await;
    let name = principal(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let completed = register_from(&install, &pending, &SoftPasskey::counting(), ORIGIN).await;
    let session = completed.cookie.unwrap();
    let removal = listed_factors(&install, &session).await["passkeys"][0]["remove"].clone();
    let refused = remove(&install, &session, &removal, None).await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_eq!(
        refused.body["type"],
        "urn:vauban:problem:last-second-factor"
    );
}

#[tokio::test]
async fn a_factor_beside_another_is_removed_while_a_second_factor_is_required() {
    let install = install_where_a_second_factor_is(true).await;
    let name = principal(&install).await;
    let session = enrolled_by_totp(&install, &name).await.0.cookie.unwrap();
    enrol_passkey_beside(&install, &session, &SoftPasskey::counting()).await;
    let removal = listed_factors(&install, &session).await["totp"][0]["remove"].clone();
    let removed = remove(&install, &session, &removal, None).await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{}", removed.body);
}

#[tokio::test]
async fn the_last_factor_is_removed_when_it_is_left_to_each() {
    let install = install_where_a_second_factor_is(false).await;
    let name = principal(&install).await;
    let session = signed_in(&install, &name).await;
    let begun = send(
        &install,
        request("POST", "/api/second-factors/totp", Some(&session), None),
    )
    .await;
    let secret = begun.body["secret"].as_str().unwrap().to_owned();
    let confirm = begun.body["confirm"]["href"].as_str().unwrap().to_owned();
    let code = code_of(&secret, SystemTime::now());
    let body = json!({ "code": code });
    send(
        &install,
        request("POST", &confirm, Some(&session), Some(body)),
    )
    .await;
    let removal = listed_factors(&install, &session).await["totp"][0]["remove"].clone();
    let proof = json!({ "code": code_for_the_step_after(&secret, SystemTime::now()) });
    let removed = remove(&install, &session, &removal, Some(proof)).await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{}", removed.body);
}

/// What `serve` does at startup when the chart requires a second factor from install time.
async fn require_from_install_time(install: &Install) {
    require_second_factors_from_install(
        &PostgresSecondFactorPolicy::new(install.pool.clone()),
        &LocalAuthorisation::new(PostgresGrants::new(install.pool.clone())),
        &PostgresAudit::new(install.audit.clone()),
    )
    .await
    .unwrap();
}

async fn now(install: &Install) -> sqlx::types::time::OffsetDateTime {
    sqlx::query_scalar("SELECT now()")
        .fetch_one(&install.audit)
        .await
        .unwrap()
}

/// What the system principal is recorded deciding about the second-factor policy since `since`.
async fn decided_by_the_system_since(
    install: &Install,
    since: sqlx::types::time::OffsetDateTime,
) -> Vec<Audited> {
    sqlx::query_as(
        "SELECT code, action, outcome FROM audit_record
         WHERE actor = 'ffffffff-ffff-ffff-ffff-ffffffffffff' AND code LIKE 'second_factors_%'
           AND recorded_at >= $1
         ORDER BY recorded_at",
    )
    .bind(since)
    .fetch_all(&install.audit)
    .await
    .unwrap()
}

#[tokio::test]
async fn required_from_install_time_a_second_factor_is_required_while_nobody_has_decided() {
    let install = install().await;
    let (_, administrator) = administrator(&install).await;
    require_from_install_time(&install).await;
    assert_eq!(
        read_policy(&install, &administrator).await.body["isRequired"],
        true
    );
}

#[tokio::test]
async fn requiring_from_install_time_never_undoes_an_administrators_decision() {
    let install = install().await;
    let (_, administrator) = administrator(&install).await;
    set_policy(&install, &administrator, false).await;
    require_from_install_time(&install).await;
    assert_eq!(
        read_policy(&install, &administrator).await.body["isRequired"],
        false
    );
}

#[tokio::test]
async fn requiring_from_install_time_is_audited_once_as_the_systems_decision() {
    let install = install().await;
    let since = now(&install).await;
    require_from_install_time(&install).await;
    require_from_install_time(&install).await;
    assert_eq!(
        decided_by_the_system_since(&install, since).await,
        [Audited {
            code: "second_factors_required".to_owned(),
            action: "set_policy".to_owned(),
            outcome: "permitted".to_owned(),
        }]
    );
}

#[tokio::test]
async fn required_from_install_time_the_bootstrap_principal_enrols_at_its_first_sign_in() {
    let install = install().await;
    require_from_install_time(&install).await;
    let operator = format!("operator-{}", uuid::Uuid::now_v7().simple());
    bootstrap_principal(
        &PostgresPrincipals::new(install.pool.clone()),
        &Argon2Passwords::new(1),
        &operator.parse().unwrap(),
        &Password::new(PASSWORD.to_owned()),
    )
    .await
    .unwrap();
    appoint_install_administrator(
        &PostgresPrincipals::new(install.pool.clone()),
        &PostgresGrants::new(install.pool.clone()),
        &operator.parse().unwrap(),
    )
    .await
    .unwrap();
    let first = sign_in(&install, &operator).await;
    assert_eq!(first.body, enrolment_due(StatusCode::ACCEPTED));
    let (completed, _) = enrolled_by_totp(&install, &operator).await;
    assert_eq!(completed.status, StatusCode::CREATED, "{}", completed.body);
}

/// Signs in with the password, then with the passkey alone.
async fn sign_in_with_passkey(install: &Install, name: &str, passkey: &mut SoftPasskey) -> Answer {
    let pending = sign_in(install, name).await.cookie.unwrap();
    let challenged = send(
        install,
        request(
            "POST",
            "/api/session/passkey-challenge",
            Some(&pending),
            None,
        ),
    )
    .await;
    assert_eq!(challenged.status, StatusCode::OK, "{}", challenged.body);
    let answer = passkey.assert(&challenged.body["options"], ORIGIN);
    let verify = challenged.body["verify"]["href"].as_str().unwrap();
    send(
        install,
        request("POST", verify, Some(&pending), Some(answer)),
    )
    .await
}

#[tokio::test]
async fn operators_sharing_the_bootstrap_principal_each_sign_in_with_a_passkey_of_their_own() {
    let install = install_where_a_second_factor_is(true).await;
    let operator = format!("operator-{}", uuid::Uuid::now_v7().simple());
    bootstrap_principal(
        &PostgresPrincipals::new(install.pool.clone()),
        &Argon2Passwords::new(1),
        &operator.parse().unwrap(),
        &Password::new(PASSWORD.to_owned()),
    )
    .await
    .unwrap();
    let pending = sign_in(&install, &operator).await.cookie.unwrap();
    let first = SoftPasskey::counting();
    let completed = register_from(&install, &pending, &first, ORIGIN).await;
    let session = completed.cookie.unwrap();
    let mut second = SoftPasskey::counting();
    let enrolled = enrol_passkey_beside(&install, &session, &second).await;
    assert_eq!(enrolled.status, StatusCode::CREATED, "{}", enrolled.body);
    let signed_in = sign_in_with_passkey(&install, &operator, &mut second).await;
    assert_eq!(signed_in.status, StatusCode::CREATED, "{}", signed_in.body);
}

#[tokio::test]
async fn after_a_restart_the_policy_an_administrator_left_to_each_stays_left_to_each() {
    let install = install().await;
    let (_, administrator) = administrator(&install).await;
    require_from_install_time(&install).await;
    set_policy(&install, &administrator, false).await;
    require_from_install_time(&install).await;
    assert_eq!(
        read_policy(&install, &administrator).await.body["isRequired"],
        false
    );
}

/// Requires the policy as the previous release did: without recording that it was decided.
async fn require_as_the_previous_release(install: &Install) {
    sqlx::query("INSERT INTO second_factor_policy (id) VALUES (1)")
        .execute(&install.pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn requiring_from_install_time_a_policy_already_required_records_nothing() {
    let install = install().await;
    require_as_the_previous_release(&install).await;
    let since = now(&install).await;
    require_from_install_time(&install).await;
    assert_eq!(decided_by_the_system_since(&install, since).await, []);
}
