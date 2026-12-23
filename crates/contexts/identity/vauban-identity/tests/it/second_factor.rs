//! A second factor: a session pending it, and TOTP factors enrolled under the keyring.

use crate::support;

use std::net::SocketAddr;
use std::time::SystemTime;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use sqlx::PgPool;
use support::SoftPasskey;
use tower::ServiceExt;
use vauban_identity::application::{
    EnrolledAs, Enrolment, LocalAuthorisation, TotpFactors, appoint_install_administrator,
    bootstrap_principal, close_ended_passkey_ceremonies, close_ended_pending_sessions,
    reseal_totp_factors,
};
use vauban_identity::domain::{
    PasskeyRelyingParty, Password, RecoveryCode, SessionLifetime, TimeStep, TotpKeyring, TotpSecret,
};
use vauban_identity::infrastructure::audit::PostgresAudit;
use vauban_identity::infrastructure::http::{
    self, PasskeySignInApi, RecoveryApi, SecondFactorResetApi, SecondFactorsApi, SessionApi,
    TrustedProxies,
};
use vauban_identity::infrastructure::passwords::Argon2Passwords;
use vauban_identity::infrastructure::postgres::{
    PostgresGrants, PostgresPasskeyCeremonies, PostgresPasskeys, PostgresPendingSessions,
    PostgresPrincipals, PostgresRecoveryCodes, PostgresSecondFactorReset, PostgresSessions,
    PostgresSignInThrottle, PostgresTotpFactors,
};
use vauban_identity_contract::PrincipalId;

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const AUDIT_WRITER: &str = "postgres://vauban_audit_writer:audit_pw@localhost:5432/vauban";
const MIGRATION: &str = "postgres://vauban_migration:migration_pw@localhost:5432/vauban";
const PASSWORD: &str = "correct horse battery staple";
const OLD_KEY: &str = "old=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
const NEW_KEY: &str = "new=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI";

async fn connect(variable: &str, local: &str) -> PgPool {
    let url = std::env::var(variable).unwrap_or_else(|_| local.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

async fn pool() -> PgPool {
    connect("DATABASE_URL", APP).await
}

/// Ages the principal's pending sessions as the migration role: the application never updates
/// one.
async fn age_pending_sessions(name: &str, age: &str) {
    let url =
        std::env::var("VAUBAN_MIGRATION_DATABASE_URL").unwrap_or_else(|_| MIGRATION.to_owned());
    let pool = PgPool::connect(&url)
        .await
        .expect("the migration role connects");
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

struct Install {
    app: Router,
    pool: PgPool,
    audit: PgPool,
    client: SocketAddr,
}

async fn install_with(keys: &str) -> Install {
    install_with_settings(keys, Some(ORIGIN)).await
}

async fn install_with_settings(keys: &str, public_url: Option<&str>) -> Install {
    let pool = pool().await;
    let relying_party = || -> Option<PasskeyRelyingParty> {
        public_url.map(|url| url.parse().expect("a valid public URL"))
    };
    let audit = connect("VAUBAN_AUDIT_DATABASE_URL", AUDIT_WRITER).await;
    let keyring: TotpKeyring = keys.parse().unwrap();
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
        relying_party(),
    );
    let passkey_sign_in = PasskeySignInApi::new(
        PostgresPendingSessions::new(pool.clone()),
        PostgresSessions::new(pool.clone()),
        PostgresSignInThrottle::new(pool.clone()),
        PostgresPasskeys::new(pool.clone()),
        PostgresPasskeyCeremonies::new(pool.clone()),
        relying_party(),
        LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
        PostgresAudit::new(audit.clone()),
    );
    let recovery = RecoveryApi::new(
        PostgresPendingSessions::new(pool.clone()),
        PostgresSessions::new(pool.clone()),
        PostgresSignInThrottle::new(pool.clone()),
        PostgresRecoveryCodes::new(pool.clone()),
        LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
        PostgresAudit::new(audit.clone()),
    );
    let reset = SecondFactorResetApi::new(
        PostgresSessions::new(pool.clone()),
        SessionLifetime::default(),
        PostgresPrincipals::new(pool.clone()),
        PostgresSecondFactorReset::new(pool.clone()),
        LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
        PostgresAudit::new(audit.clone()),
    );
    Install {
        app: crate::as_assembled(
            http::router(sessions)
                .merge(http::second_factors_router(second_factors))
                .merge(http::recovery_router(recovery))
                .merge(http::passkey_sign_in_router(passkey_sign_in))
                .merge(http::second_factor_reset_router(reset)),
        ),
        pool,
        audit,
        client: a_client_of_its_own(),
    }
}

async fn install() -> Install {
    install_with(NEW_KEY).await
}

fn a_client_of_its_own() -> SocketAddr {
    let [.., a, b, c, d] = uuid::Uuid::now_v7().as_u128().to_be_bytes();
    let network = std::net::Ipv6Addr::new(
        0xfd01,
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
    retry_after: Option<String>,
    cache_control: Option<String>,
    body: Value,
}

async fn send(install: &Install, mut request: Request<Body>) -> Answer {
    request.extensions_mut().insert(ConnectInfo(install.client));
    let response = install.app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let header_text = |name| {
        response
            .headers()
            .get(name)
            .map(|value: &header::HeaderValue| value.to_str().unwrap().to_owned())
    };
    let cookie =
        header_text(header::SET_COOKIE).map(|set| set.split(';').next().unwrap().to_owned());
    let retry_after = header_text(header::RETRY_AFTER);
    let cache_control = header_text(header::CACHE_CONTROL);
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    Answer {
        status,
        cookie,
        retry_after,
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

/// Signs in without a second factor, and answers the session cookie.
async fn signed_in(install: &Install, name: &str) -> String {
    sign_in(install, name)
        .await
        .cookie
        .expect("a session cookie")
}

fn code_of(secret: &str, now: SystemTime) -> String {
    let bytes = totp_rs::Secret::try_from_base32(secret)
        .unwrap()
        .as_bytes()
        .to_vec();
    TotpSecret::from_bytes(bytes).code_at(TimeStep::at(now))
}

fn code_for_the_step_after(secret: &str, now: SystemTime) -> String {
    code_of(secret, now + std::time::Duration::from_secs(30))
}

struct Enrolled {
    factor: String,
    secret: String,
    confirmed: Value,
}

impl Enrolled {
    fn recovery_codes(&self) -> Vec<String> {
        shown_in(&self.confirmed["recoveryCodes"])
    }
}

fn shown_in(codes: &Value) -> Vec<String> {
    codes
        .as_array()
        .expect("recovery codes are shown")
        .iter()
        .map(|code| code.as_str().unwrap().to_owned())
        .collect()
}

/// Enrols a TOTP factor for the principal the session cookie belongs to.
async fn enrol(install: &Install, session: &str) -> Enrolled {
    let begun = send(
        install,
        request("POST", "/api/second-factors/totp", Some(session), None),
    )
    .await;
    assert_eq!(begun.status, StatusCode::CREATED, "{}", begun.body);
    let secret = begun.body["secret"].as_str().unwrap().to_owned();
    let confirm = begun.body["confirm"]["href"].as_str().unwrap().to_owned();
    let code = code_of(&secret, SystemTime::now());
    let confirmed = send(
        install,
        request(
            "POST",
            &confirm,
            Some(session),
            Some(json!({ "code": code })),
        ),
    )
    .await;
    assert_eq!(confirmed.status, StatusCode::CREATED, "{}", confirmed.body);
    Enrolled {
        factor: begun.body["id"].as_str().unwrap().to_owned(),
        secret,
        confirmed: confirmed.body,
    }
}

/// A principal holding a TOTP factor, signed out again: its name and the factor.
async fn principal_with_totp(install: &Install) -> (String, Enrolled) {
    let name = principal(install).await;
    let session = signed_in(install, &name).await;
    let enrolled = enrol(install, &session).await;
    (name, enrolled)
}

fn removal_of(enrolled: &Enrolled) -> String {
    format!("/api/second-factors/totp/{}", enrolled.factor)
}

/// Removes the factor, proving the second factor with a current code of it.
async fn remove_proven_by_code(install: &Install, session: &str, enrolled: &Enrolled) -> Answer {
    let code = code_for_the_step_after(&enrolled.secret, SystemTime::now());
    send(
        install,
        request(
            "DELETE",
            &removal_of(enrolled),
            Some(session),
            Some(json!({ "code": code })),
        ),
    )
    .await
}

async fn complete(install: &Install, pending: &str, code: &str) -> Answer {
    send(
        install,
        request(
            "POST",
            "/api/session/totp",
            Some(pending),
            Some(json!({ "code": code })),
        ),
    )
    .await
}

async fn read_session(install: &Install, cookie: &str) -> Answer {
    send(install, request("GET", "/api/session", Some(cookie), None)).await
}

#[tokio::test]
async fn a_principal_without_a_second_factor_signs_in_at_once() {
    let install = install().await;
    let name = principal(&install).await;
    assert_eq!(sign_in(&install, &name).await.status, StatusCode::CREATED);
}

#[tokio::test]
async fn the_right_password_of_a_principal_with_a_factor_leaves_the_session_pending() {
    let install = install().await;
    let (name, _) = principal_with_totp(&install).await;
    let pending = sign_in(&install, &name).await;
    assert_eq!(pending.status, StatusCode::ACCEPTED);
    assert_eq!(
        pending.body["affordances"],
        json!({
            "verifyTotp": { "method": "POST", "href": "/api/session/totp" },
            "useRecoveryCode": { "method": "POST", "href": "/api/session/recovery-code" },
            "signOut": { "method": "DELETE", "href": "/api/session" }
        })
    );
    assert!(pending.cookie.is_some());
}

#[tokio::test]
async fn a_pending_session_authorises_nothing() {
    let install = install().await;
    let (name, _) = principal_with_totp(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let factors = send(
        &install,
        request("GET", "/api/second-factors", Some(&pending), None),
    )
    .await;
    assert_eq!(factors.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_pending_session_reads_back_as_waiting_for_its_second_factor() {
    let install = install().await;
    let (name, _) = principal_with_totp(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let read = read_session(&install, &pending).await;
    assert_eq!(read.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        read.body["type"],
        "urn:vauban:problem:second-factor-required"
    );
    assert_eq!(
        read.body["affordances"]["verifyTotp"]["href"],
        "/api/session/totp"
    );
    assert!(read.body["affordances"].get("signIn").is_none());
}

#[tokio::test]
async fn the_right_code_completes_the_session_under_a_new_secret() {
    let install = install().await;
    let (name, enrolled) = principal_with_totp(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let code = code_for_the_step_after(&enrolled.secret, SystemTime::now());
    let completed = complete(&install, &pending, &code).await;
    assert_eq!(completed.status, StatusCode::CREATED, "{}", completed.body);
    assert_eq!(completed.body["principal"]["name"], name.as_str());
    let session = completed.cookie.unwrap();
    assert_ne!(session, pending);
    assert_eq!(
        read_session(&install, &session).await.status,
        StatusCode::OK
    );
    assert_eq!(
        read_session(&install, &pending).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn a_wrong_code_is_refused_and_the_session_stays_pending() {
    let install = install().await;
    let (name, enrolled) = principal_with_totp(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let refused = complete(&install, &pending, "000000").await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        refused.body["type"],
        "urn:vauban:problem:second-factor-refused"
    );
    let code = code_for_the_step_after(&enrolled.secret, SystemTime::now());
    assert_eq!(
        complete(&install, &pending, &code).await.status,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn a_code_is_accepted_once_and_its_replay_is_refused() {
    let install = install().await;
    let (name, enrolled) = principal_with_totp(&install).await;
    let code = code_for_the_step_after(&enrolled.secret, SystemTime::now());
    let first = sign_in(&install, &name).await.cookie.unwrap();
    assert_eq!(
        complete(&install, &first, &code).await.status,
        StatusCode::CREATED
    );
    let second = sign_in(&install, &name).await.cookie.unwrap();
    let replayed = complete(&install, &second, &code).await;
    assert_eq!(replayed.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_code_that_confirmed_the_enrolment_is_not_accepted_again() {
    let install = install().await;
    let name = principal(&install).await;
    let session = signed_in(&install, &name).await;
    let now = SystemTime::now();
    let enrolled = enrol(&install, &session).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let replayed = complete(&install, &pending, &code_of(&enrolled.secret, now)).await;
    assert_eq!(replayed.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_pending_session_ends_after_five_minutes() {
    let install = install().await;
    let (name, enrolled) = principal_with_totp(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    age_pending_sessions(&name, "5 minutes").await;
    let code = code_for_the_step_after(&enrolled.secret, SystemTime::now());
    let ended = complete(&install, &pending, &code).await;
    assert_eq!(ended.status, StatusCode::UNAUTHORIZED);
    assert_eq!(ended.body["type"], "urn:vauban:problem:session-required");
}

#[tokio::test]
async fn after_five_wrong_codes_the_principal_waits_and_the_pending_session_ends() {
    let install = install().await;
    let (name, enrolled) = principal_with_totp(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    for _ in 0..5 {
        complete(&install, &pending, "000000").await;
    }
    let code = code_for_the_step_after(&enrolled.secret, SystemTime::now());
    let throttled = complete(&install, &pending, &code).await;
    assert_eq!(throttled.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(throttled.retry_after.as_deref(), Some("30"));
    assert_eq!(
        throttled.body["type"],
        "urn:vauban:problem:sign-in-throttled"
    );
    let ended = complete(&install, &pending, &code).await;
    assert_eq!(ended.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_second_step_waits_for_the_principal_whatever_session_tries_it() {
    let install = install().await;
    let (name, enrolled) = principal_with_totp(&install).await;
    let first = sign_in(&install, &name).await.cookie.unwrap();
    for _ in 0..5 {
        complete(&install, &first, "000000").await;
    }
    let second = sign_in(&install, &name).await.cookie.unwrap();
    let code = code_for_the_step_after(&enrolled.secret, SystemTime::now());
    let throttled = complete(&install, &second, &code).await;
    assert_eq!(throttled.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn signing_out_ends_a_pending_session() {
    let install = install().await;
    let (name, enrolled) = principal_with_totp(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let signed_out = send(
        &install,
        request("DELETE", "/api/session", Some(&pending), None),
    )
    .await;
    assert_eq!(signed_out.status, StatusCode::NO_CONTENT);
    let code = code_for_the_step_after(&enrolled.secret, SystemTime::now());
    assert_eq!(
        complete(&install, &pending, &code).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn an_enrolment_not_yet_confirmed_asks_for_no_second_step() {
    let install = install().await;
    let name = principal(&install).await;
    let session = signed_in(&install, &name).await;
    let begun = send(
        &install,
        request("POST", "/api/second-factors/totp", Some(&session), None),
    )
    .await;
    assert_eq!(begun.status, StatusCode::CREATED);
    assert_eq!(sign_in(&install, &name).await.status, StatusCode::CREATED);
}

#[tokio::test]
async fn beginning_an_enrolment_shows_the_secret_and_how_to_confirm_it() {
    let install = install().await;
    let name = principal(&install).await;
    let session = signed_in(&install, &name).await;
    let begun = send(
        &install,
        request("POST", "/api/second-factors/totp", Some(&session), None),
    )
    .await;
    let id = begun.body["id"].as_str().unwrap();
    let uri = begun.body["uri"].as_str().unwrap();
    assert!(uri.starts_with(&format!("otpauth://totp/Vauban:{name}?secret=")));
    assert_eq!(
        begun.body["confirm"],
        json!({ "method": "POST", "href": format!("/api/second-factors/totp/{id}/confirmation") })
    );
}

#[tokio::test]
async fn a_wrong_code_confirms_no_enrolment() {
    let install = install().await;
    let name = principal(&install).await;
    let session = signed_in(&install, &name).await;
    let begun = send(
        &install,
        request("POST", "/api/second-factors/totp", Some(&session), None),
    )
    .await;
    let confirm = begun.body["confirm"]["href"].as_str().unwrap();
    let refused = send(
        &install,
        request(
            "POST",
            confirm,
            Some(&session),
            Some(json!({ "code": "000000" })),
        ),
    )
    .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(sign_in(&install, &name).await.status, StatusCode::CREATED);
}

#[tokio::test]
async fn enrolling_takes_a_session() {
    let install = install().await;
    let begun = send(
        &install,
        request("POST", "/api/second-factors/totp", None, None),
    )
    .await;
    assert_eq!(begun.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_principal_s_factors_are_listed_with_how_to_remove_each() {
    let install = install().await;
    let name = principal(&install).await;
    let session = signed_in(&install, &name).await;
    let enrolled = enrol(&install, &session).await;
    let listed = send(
        &install,
        request("GET", "/api/second-factors", Some(&session), None),
    )
    .await;
    assert_eq!(listed.status, StatusCode::OK);
    let factor = &listed.body["totp"][0];
    assert_eq!(factor["id"], enrolled.factor.as_str());
    assert_eq!(
        factor["remove"],
        json!({ "method": "DELETE", "href": format!("/api/second-factors/totp/{}", enrolled.factor) })
    );
    assert_eq!(
        listed.body["enrolTotp"],
        json!({ "method": "POST", "href": "/api/second-factors/totp" })
    );
}

#[tokio::test]
async fn removing_the_factor_leaves_sign_in_with_a_password_alone() {
    let install = install().await;
    let name = principal(&install).await;
    let session = signed_in(&install, &name).await;
    let enrolled = enrol(&install, &session).await;
    let removed = remove_proven_by_code(&install, &session, &enrolled).await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    assert_eq!(sign_in(&install, &name).await.status, StatusCode::CREATED);
}

#[tokio::test]
async fn a_principal_cannot_remove_another_s_factor() {
    let install = install().await;
    let (_, enrolled) = principal_with_totp(&install).await;
    let other = signed_in(&install, &principal(&install).await).await;
    let uri = format!("/api/second-factors/totp/{}", enrolled.factor);
    let removed = send(&install, request("DELETE", &uri, Some(&other), None)).await;
    assert_eq!(removed.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_secret_is_kept_sealed_never_in_the_clear() {
    let install = install().await;
    let (_, enrolled) = principal_with_totp(&install).await;
    let (key_id, sealed): (String, Vec<u8>) =
        sqlx::query_as("SELECT key_id, sealed_secret FROM totp_factor WHERE id = $1::uuid")
            .bind(&enrolled.factor)
            .fetch_one(&install.pool)
            .await
            .unwrap();
    let secret = totp_rs::Secret::try_from_base32(&enrolled.secret).unwrap();
    let bytes = secret.as_bytes();
    assert_eq!(key_id, "new");
    assert!(!sealed.windows(bytes.len()).any(|window| window == bytes));
}

#[tokio::test]
async fn a_secret_sealed_under_an_older_key_still_verifies() {
    let before = install_with(OLD_KEY).await;
    let (name, enrolled) = principal_with_totp(&before).await;
    let rotated = install_with(&format!("{NEW_KEY},{OLD_KEY}")).await;
    let pending = sign_in(&rotated, &name).await.cookie.unwrap();
    let code = code_for_the_step_after(&enrolled.secret, SystemTime::now());
    assert_eq!(
        complete(&rotated, &pending, &code).await.status,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn maintenance_reseals_every_secret_under_the_newest_key() {
    let before = install_with(OLD_KEY).await;
    let (name, enrolled) = principal_with_totp(&before).await;
    let rotated: TotpKeyring = format!("{NEW_KEY},{OLD_KEY}").parse().unwrap();
    let factors = PostgresTotpFactors::new(before.pool.clone());
    let resealing = reseal_totp_factors(&factors, &rotated).await.unwrap();
    assert!(resealing.resealed >= 1);
    let after = install_with(NEW_KEY).await;
    let pending = sign_in(&after, &name).await.cookie.unwrap();
    let code = code_for_the_step_after(&enrolled.secret, SystemTime::now());
    assert_eq!(
        complete(&after, &pending, &code).await.status,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn without_a_key_enrolment_is_unavailable() {
    let install = install_with("").await;
    let name = principal(&install).await;
    let session = signed_in(&install, &name).await;
    let begun = send(
        &install,
        request("POST", "/api/second-factors/totp", Some(&session), None),
    )
    .await;
    assert_eq!(begun.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(begun.body["type"], "urn:vauban:problem:totp-unavailable");
}

#[tokio::test]
async fn maintenance_closes_the_pending_sessions_past_five_minutes() {
    let install = install().await;
    let (name, _) = principal_with_totp(&install).await;
    sign_in(&install, &name).await;
    age_pending_sessions(&name, "6 minutes").await;
    close_ended_pending_sessions(&PostgresPendingSessions::new(install.pool.clone()))
        .await
        .unwrap();
    let (left,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM pending_session
         WHERE principal_id = (SELECT id FROM principal WHERE name = $1)",
    )
    .bind(&name)
    .fetch_one(&install.pool)
    .await
    .unwrap();
    assert_eq!(left, 0);
}

#[derive(Debug, PartialEq, sqlx::FromRow)]
struct Audited {
    code: String,
    action: String,
    outcome: String,
    actor_is_the_principal: bool,
}

async fn principal_id(install: &Install, name: &str) -> uuid::Uuid {
    sqlx::query_scalar("SELECT id FROM principal WHERE name = $1")
        .bind(name)
        .fetch_one(&install.pool)
        .await
        .unwrap()
}

async fn audited(install: &Install, name: &str) -> Vec<Audited> {
    let principal = principal_id(install, name).await;
    sqlx::query_as(
        "SELECT code, action, outcome, actor = principal AS actor_is_the_principal
         FROM audit_record WHERE principal = $1 AND repository IS NULL ORDER BY recorded_at",
    )
    .bind(principal)
    .fetch_all(&install.audit)
    .await
    .unwrap()
}

fn written_by_itself(code: &str) -> Audited {
    Audited {
        code: code.to_owned(),
        action: "write".to_owned(),
        outcome: "permitted".to_owned(),
        actor_is_the_principal: true,
    }
}

#[tokio::test]
async fn enrolling_a_factor_is_audited_as_the_principal_writing_its_own_credentials() {
    let install = install().await;
    let (name, _) = principal_with_totp(&install).await;
    assert_eq!(
        audited(&install, &name).await,
        [
            written_by_itself("totp_enrolled"),
            written_by_itself("recovery_codes_issued")
        ]
    );
}

#[tokio::test]
async fn removing_a_factor_is_audited_as_the_principal_writing_its_own_credentials() {
    let install = install().await;
    let name = principal(&install).await;
    let session = signed_in(&install, &name).await;
    let enrolled = enrol(&install, &session).await;
    remove_proven_by_code(&install, &session, &enrolled).await;
    assert_eq!(
        audited(&install, &name).await,
        [
            written_by_itself("totp_enrolled"),
            written_by_itself("recovery_codes_issued"),
            written_by_itself("totp_removed")
        ]
    );
}

async fn issue_recovery_codes(install: &Install, session: &str) -> Answer {
    send(
        install,
        request(
            "POST",
            "/api/second-factors/recovery-codes",
            Some(session),
            None,
        ),
    )
    .await
}

fn codes_in(issued: &Answer) -> Vec<String> {
    shown_in(&issued.body["codes"])
}

async fn list_factors(install: &Install, session: &str) -> Answer {
    send(
        install,
        request("GET", "/api/second-factors", Some(session), None),
    )
    .await
}

#[tokio::test]
async fn ten_recovery_codes_are_issued_and_shown() {
    let install = install().await;
    let session = signed_in(&install, &principal(&install).await).await;
    let issued = issue_recovery_codes(&install, &session).await;
    assert_eq!(issued.status, StatusCode::CREATED, "{}", issued.body);
    assert_eq!(codes_in(&issued).len(), 10);
}

#[tokio::test]
async fn the_factors_list_counts_the_recovery_codes_left_and_offers_a_new_set() {
    let install = install().await;
    let session = signed_in(&install, &principal(&install).await).await;
    issue_recovery_codes(&install, &session).await;
    let listed = list_factors(&install, &session).await;
    assert_eq!(listed.body["recoveryCodesLeft"], 10);
    assert_eq!(
        listed.body["issueRecoveryCodes"],
        json!({ "method": "POST", "href": "/api/second-factors/recovery-codes" })
    );
}

#[tokio::test]
async fn a_new_set_of_recovery_codes_replaces_the_one_before() {
    let install = install().await;
    let session = signed_in(&install, &principal(&install).await).await;
    issue_recovery_codes(&install, &session).await;
    issue_recovery_codes(&install, &session).await;
    let listed = list_factors(&install, &session).await;
    assert_eq!(listed.body["recoveryCodesLeft"], 10);
}

#[tokio::test]
async fn recovery_codes_are_kept_as_hashes_never_in_the_clear() {
    let install = install().await;
    let name = principal(&install).await;
    let session = signed_in(&install, &name).await;
    let codes = codes_in(&issue_recovery_codes(&install, &session).await);
    let kept: Vec<(Vec<u8>,)> = sqlx::query_as(
        "SELECT code_hash FROM recovery_code
         WHERE principal_id = (SELECT id FROM principal WHERE name = $1)",
    )
    .bind(&name)
    .fetch_all(&install.pool)
    .await
    .unwrap();
    let in_the_clear = kept.iter().any(|(hash,)| {
        codes.iter().any(|code| {
            let bytes = code.replace('-', "").into_bytes();
            hash.windows(bytes.len()).any(|window| window == bytes)
        })
    });
    assert_eq!((kept.len(), in_the_clear), (10, false));
}

#[tokio::test]
async fn enrolling_a_first_one_time_code_factor_issues_ten_recovery_codes() {
    let install = install().await;
    let session = signed_in(&install, &principal(&install).await).await;
    let enrolled = enrol(&install, &session).await;
    assert_eq!(enrolled.recovery_codes().len(), 10);
}

#[tokio::test]
async fn enrolling_a_first_passkey_issues_ten_recovery_codes() {
    let install = install().await;
    let session = signed_in(&install, &principal(&install).await).await;
    let enrolled = enrol_passkey(&install, &session, &SoftPasskey::counting()).await;
    assert_eq!(shown_in(&enrolled.body["recoveryCodes"]).len(), 10);
}

/// Confirms the TOTP factor `begun` awaits, with its current code.
async fn confirm_begun(install: &Install, session: &str, begun: &Answer) -> Answer {
    let code = code_of(begun.body["secret"].as_str().unwrap(), SystemTime::now());
    send(
        install,
        request(
            "POST",
            begun.body["confirm"]["href"].as_str().unwrap(),
            Some(session),
            Some(json!({ "code": code })),
        ),
    )
    .await
}

#[tokio::test]
async fn two_first_factors_confirmed_at_once_issue_one_set_of_recovery_codes_which_signs_in() {
    let install = install().await;
    let name = principal(&install).await;
    let session = signed_in(&install, &name).await;
    let totp = begin_enrolment(&install, &session, None).await;
    let registration = begin_passkey(&install, &session, None).await;
    let credential = SoftPasskey::counting().register(&registration.body["options"], ORIGIN);

    let (confirmed, finished) = tokio::join!(
        confirm_begun(&install, &session, &totp),
        finish_passkey(&install, &session, credential)
    );

    let shown: Vec<Value> = [&confirmed, &finished]
        .into_iter()
        .filter_map(|answer| answer.body["recoveryCodes"].as_array().cloned())
        .flatten()
        .collect();
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let recovered = recover(&install, &pending, shown[0].as_str().unwrap()).await;
    assert_eq!(
        (
            confirmed.status,
            finished.status,
            shown.len(),
            recovered.status
        ),
        (
            StatusCode::CREATED,
            StatusCode::CREATED,
            10,
            StatusCode::CREATED
        )
    );
}

#[tokio::test]
async fn a_first_factor_whose_recovery_codes_cannot_be_kept_is_not_enrolled() {
    let install = install().await;
    let name = principal(&install).await;
    let session = signed_in(&install, &name).await;
    let begun = begin_enrolment(&install, &session, None).await;
    let held_twice = RecoveryCode::issue()[0].hash();
    let enrolment = Enrolment {
        principal: PrincipalId::from_uuid(principal_id(&install, &name).await),
        factor: begun.body["id"].as_str().unwrap().parse().unwrap(),
        enrolled_as: EnrolledAs::Any,
        first_codes: &[held_twice.clone(), held_twice],
    };

    let kept = PostgresTotpFactors::new(install.pool.clone())
        .confirm(&enrolment, TimeStep::at(SystemTime::now()))
        .await;

    let listed = list_factors(&install, &session).await;
    assert_eq!((kept.is_err(), &listed.body["totp"]), (true, &json!([])));
}

#[tokio::test]
async fn an_answer_showing_recovery_codes_is_never_stored() {
    let install = install().await;
    let by_code = signed_in(&install, &principal(&install).await).await;
    let begun = begin_enrolment(&install, &by_code, None).await;
    let by_passkey = signed_in(&install, &principal(&install).await).await;

    let answers = [
        issue_recovery_codes(&install, &by_code).await,
        confirm_begun(&install, &by_code, &begun).await,
        enrol_passkey(&install, &by_passkey, &SoftPasskey::counting()).await,
    ];

    assert_eq!(
        answers
            .each_ref()
            .map(|answer| (answer.status, answer.cache_control.as_deref())),
        [(StatusCode::CREATED, Some("no-store")); 3]
    );
}

#[tokio::test]
async fn an_answer_showing_an_authenticator_s_setup_key_is_never_stored() {
    let install = install().await;
    let session = signed_in(&install, &principal(&install).await).await;

    let begun = begin_enrolment(&install, &session, None).await;

    assert!(begun.body["secret"].is_string());
    assert_eq!(begun.cache_control.as_deref(), Some("no-store"));
}

#[tokio::test]
async fn a_recovery_code_issued_with_the_first_factor_signs_in() {
    let install = install().await;
    let (name, codes) = principal_with_recovery_codes(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let completed = recover(&install, &pending, &codes[0]).await;
    assert_eq!(completed.status, StatusCode::CREATED, "{}", completed.body);
}

#[tokio::test]
async fn the_codes_issued_with_the_first_factor_replace_any_issued_before_it() {
    let install = install().await;
    let name = principal(&install).await;
    let session = signed_in(&install, &name).await;
    let before = codes_in(&issue_recovery_codes(&install, &session).await);
    enrol(&install, &session).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let refused = recover(&install, &pending, &before[0]).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn enrolling_a_passkey_beside_a_first_factor_leaves_its_recovery_codes_valid() {
    let install = install().await;
    let (name, first) = principal_with_totp(&install).await;
    let session = signed_in_through_totp(&install, &name, &first).await;
    let further = enrol_passkey(&install, &session, &SoftPasskey::counting()).await;
    assert_eq!(
        (further.status, &further.body["recoveryCodes"]),
        (StatusCode::CREATED, &Value::Null)
    );
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let completed = recover(&install, &pending, &first.recovery_codes()[0]).await;
    assert_eq!(completed.status, StatusCode::CREATED, "{}", completed.body);
}

#[tokio::test]
async fn enrolling_a_one_time_code_factor_beside_a_passkey_issues_no_recovery_codes() {
    let install = install().await;
    let session = signed_in(&install, &principal(&install).await).await;
    enrol_passkey(&install, &session, &SoftPasskey::counting()).await;
    let further = enrol(&install, &session).await;
    assert_eq!(further.confirmed, json!({ "recoveryCodes": null }));
}

#[tokio::test]
async fn issuing_recovery_codes_takes_a_session() {
    let install = install().await;
    let issued = send(
        &install,
        request("POST", "/api/second-factors/recovery-codes", None, None),
    )
    .await;
    assert_eq!(issued.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn issuing_recovery_codes_is_audited_as_the_principal_writing_its_own_credentials() {
    let install = install().await;
    let name = principal(&install).await;
    let session = signed_in(&install, &name).await;
    issue_recovery_codes(&install, &session).await;
    assert_eq!(
        audited(&install, &name).await,
        [written_by_itself("recovery_codes_issued")]
    );
}

/// A principal holding a TOTP factor and a set of recovery codes, signed out again.
async fn principal_with_recovery_codes(install: &Install) -> (String, Vec<String>) {
    let name = principal(install).await;
    let session = signed_in(install, &name).await;
    let enrolled = enrol(install, &session).await;
    (name, enrolled.recovery_codes())
}

async fn recover(install: &Install, pending: &str, code: &str) -> Answer {
    send(
        install,
        request(
            "POST",
            "/api/session/recovery-code",
            Some(pending),
            Some(json!({ "code": code })),
        ),
    )
    .await
}

#[tokio::test]
async fn a_recovery_code_completes_the_session_under_a_new_secret() {
    let install = install().await;
    let (name, codes) = principal_with_recovery_codes(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let completed = recover(&install, &pending, &codes[0]).await;
    assert_eq!(completed.status, StatusCode::CREATED, "{}", completed.body);
    let session = completed.cookie.unwrap();
    assert_ne!(session, pending);
    assert_eq!(
        read_session(&install, &session).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_recovery_code_signs_in_once() {
    let install = install().await;
    let (name, codes) = principal_with_recovery_codes(&install).await;
    let first = sign_in(&install, &name).await.cookie.unwrap();
    recover(&install, &first, &codes[0]).await;
    let second = sign_in(&install, &name).await.cookie.unwrap();
    let refused = recover(&install, &second, &codes[0]).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        refused.body["type"],
        "urn:vauban:problem:second-factor-refused"
    );
}

#[tokio::test]
async fn a_used_recovery_code_is_no_longer_counted() {
    let install = install().await;
    let (name, codes) = principal_with_recovery_codes(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let session = recover(&install, &pending, &codes[0]).await.cookie.unwrap();
    let listed = list_factors(&install, &session).await;
    assert_eq!(listed.body["recoveryCodesLeft"], 9);
}

#[tokio::test]
async fn a_code_from_the_set_before_is_refused() {
    let install = install().await;
    let (name, enrolled) = principal_with_totp(&install).await;
    let before = enrolled.recovery_codes();
    let session = signed_in_through_totp(&install, &name, &enrolled).await;
    issue_recovery_codes(&install, &session).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let refused = recover(&install, &pending, &before[0]).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn another_principal_s_recovery_code_is_refused() {
    let install = install().await;
    let (_, theirs) = principal_with_recovery_codes(&install).await;
    let (name, _) = principal_with_recovery_codes(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let refused = recover(&install, &pending, &theirs[0]).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_wrong_recovery_code_is_refused_and_the_session_stays_pending() {
    let install = install().await;
    let (name, codes) = principal_with_recovery_codes(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let refused = recover(&install, &pending, "aaaa-aaaa-aaaa-aaaa").await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    let completed = recover(&install, &pending, &codes[0]).await;
    assert_eq!(completed.status, StatusCode::CREATED);
}

#[tokio::test]
async fn a_recovery_code_without_a_pending_session_is_refused() {
    let install = install().await;
    let (_, codes) = principal_with_recovery_codes(&install).await;
    let refused = send(
        &install,
        request(
            "POST",
            "/api/session/recovery-code",
            None,
            Some(json!({ "code": codes[0] })),
        ),
    )
    .await;
    assert_eq!(refused.body["type"], "urn:vauban:problem:session-required");
}

#[tokio::test]
async fn after_five_wrong_codes_a_recovery_code_waits_too() {
    let install = install().await;
    let (name, codes) = principal_with_recovery_codes(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    for _ in 0..5 {
        complete(&install, &pending, "000000").await;
    }
    let throttled = recover(&install, &pending, &codes[0]).await;
    assert_eq!(throttled.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn with_every_key_lost_a_recovery_code_still_signs_in() {
    let (name, codes) = principal_with_recovery_codes(&install().await).await;
    let keyless = install_with("").await;
    let pending = sign_in(&keyless, &name).await.cookie.unwrap();
    let completed = recover(&keyless, &pending, &codes[0]).await;
    assert_eq!(completed.status, StatusCode::CREATED, "{}", completed.body);
}

#[tokio::test]
async fn using_a_recovery_code_is_audited_as_the_principal_writing_its_own_credentials() {
    let install = install().await;
    let (name, codes) = principal_with_recovery_codes(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    recover(&install, &pending, &codes[0]).await;
    assert_eq!(
        audited(&install, &name).await,
        [
            written_by_itself("totp_enrolled"),
            written_by_itself("recovery_codes_issued"),
            written_by_itself("recovery_code_used")
        ]
    );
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

async fn reset(install: &Install, session: Option<&str>, name: &str) -> Answer {
    let uri = format!("/api/principals/{name}/second-factors");
    send(install, request("DELETE", &uri, session, None)).await
}

#[tokio::test]
async fn after_a_reset_the_principal_signs_in_with_its_password_alone() {
    let install = install().await;
    let (name, _) = principal_with_recovery_codes(&install).await;
    let (_, administrator) = administrator(&install).await;
    let reset = reset(&install, Some(&administrator), &name).await;
    assert_eq!(reset.status, StatusCode::NO_CONTENT, "{}", reset.body);
    assert_eq!(sign_in(&install, &name).await.status, StatusCode::CREATED);
}

#[tokio::test]
async fn a_reset_voids_the_principal_s_recovery_codes() {
    let install = install().await;
    let (name, _) = principal_with_recovery_codes(&install).await;
    let (_, administrator) = administrator(&install).await;
    reset(&install, Some(&administrator), &name).await;
    let session = signed_in(&install, &name).await;
    let listed = list_factors(&install, &session).await;
    assert_eq!(listed.body["recoveryCodesLeft"], 0);
}

#[tokio::test]
async fn a_reset_ends_the_principal_s_sessions() {
    let install = install().await;
    let name = principal(&install).await;
    let session = signed_in(&install, &name).await;
    enrol(&install, &session).await;
    let (_, administrator) = administrator(&install).await;
    reset(&install, Some(&administrator), &name).await;
    assert_eq!(
        read_session(&install, &session).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn a_reset_ends_the_principal_s_pending_sessions() {
    let install = install().await;
    let (name, codes) = principal_with_recovery_codes(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let (_, administrator) = administrator(&install).await;
    reset(&install, Some(&administrator), &name).await;
    let ended = recover(&install, &pending, &codes[0]).await;
    assert_eq!(ended.body["type"], "urn:vauban:problem:session-required");
}

#[tokio::test]
async fn a_reset_leaves_the_administrator_s_own_session() {
    let install = install().await;
    let (name, _) = principal_with_totp(&install).await;
    let (_, administrator) = administrator(&install).await;
    reset(&install, Some(&administrator), &name).await;
    assert_eq!(
        read_session(&install, &administrator).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_principal_who_does_not_administer_the_install_cannot_reset() {
    let install = install().await;
    let (name, _) = principal_with_totp(&install).await;
    let other = signed_in(&install, &principal(&install).await).await;
    let refused = reset(&install, Some(&other), &name).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(sign_in(&install, &name).await.status, StatusCode::ACCEPTED);
}

#[tokio::test]
async fn resetting_takes_a_session() {
    let install = install().await;
    let (name, _) = principal_with_totp(&install).await;
    assert_eq!(
        reset(&install, None, &name).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn resetting_a_principal_of_no_such_name_is_not_found() {
    let install = install().await;
    let (_, administrator) = administrator(&install).await;
    let missing = reset(&install, Some(&administrator), "nobody-of-that-name").await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_reset_is_audited_as_the_administrator_administering_the_install() {
    let install = install().await;
    let (name, _) = principal_with_totp(&install).await;
    let (_, administrator) = administrator(&install).await;
    reset(&install, Some(&administrator), &name).await;
    let recorded = audited(&install, &name).await;
    assert_eq!(
        recorded.last(),
        Some(&Audited {
            code: "second_factors_reset".to_owned(),
            action: "administer".to_owned(),
            outcome: "permitted".to_owned(),
            actor_is_the_principal: false,
        })
    );
}

/// Ages the principal's sessions' second step as the migration role: the application never
/// updates one.
async fn age_second_step(name: &str, age: &str) {
    let url =
        std::env::var("VAUBAN_MIGRATION_DATABASE_URL").unwrap_or_else(|_| MIGRATION.to_owned());
    let pool = PgPool::connect(&url)
        .await
        .expect("the migration role connects");
    sqlx::query(
        "UPDATE vauban.session SET second_step_at = now() - $2::interval
         WHERE principal_id = (SELECT id FROM vauban.principal WHERE name = $1)",
    )
    .bind(name)
    .bind(age)
    .execute(&pool)
    .await
    .unwrap();
}

/// A principal holding a TOTP factor, signed in by password alone over five minutes ago: its
/// session and the factor.
async fn signed_in_with_totp(install: &Install) -> (String, Enrolled) {
    let name = principal(install).await;
    let session = signed_in(install, &name).await;
    let enrolled = enrol(install, &session).await;
    age_second_step(&name, "5 minutes").await;
    (session, enrolled)
}

/// Signs the principal in through its TOTP second step, and answers the session cookie.
async fn signed_in_through_totp(install: &Install, name: &str, enrolled: &Enrolled) -> String {
    let pending = sign_in(install, name).await.cookie.unwrap();
    let code = code_for_the_step_after(&enrolled.secret, SystemTime::now());
    complete(install, &pending, &code).await.cookie.unwrap()
}

async fn remove_unproven(install: &Install, session: &str, enrolled: &Enrolled) -> Answer {
    send(
        install,
        request("DELETE", &removal_of(enrolled), Some(session), None),
    )
    .await
}

async fn remove_with_code(
    install: &Install,
    session: &str,
    enrolled: &Enrolled,
    code: &str,
) -> Answer {
    send(
        install,
        request(
            "DELETE",
            &removal_of(enrolled),
            Some(session),
            Some(json!({ "code": code })),
        ),
    )
    .await
}

#[tokio::test]
async fn removing_a_factor_without_a_fresh_proof_is_refused() {
    let install = install().await;
    let (session, enrolled) = signed_in_with_totp(&install).await;
    let refused = remove_unproven(&install, &session, &enrolled).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(
        refused.body["type"],
        "urn:vauban:problem:second-factor-proof-required"
    );
    assert_eq!(
        refused.body["affordances"]["proveWithTotp"],
        json!({ "method": "DELETE", "href": removal_of(&enrolled) })
    );
}

#[tokio::test]
async fn a_refused_removal_leaves_the_factor_enrolled() {
    let install = install().await;
    let name = principal(&install).await;
    let session = signed_in(&install, &name).await;
    let enrolled = enrol(&install, &session).await;
    age_second_step(&name, "5 minutes").await;
    remove_unproven(&install, &session, &enrolled).await;
    assert_eq!(sign_in(&install, &name).await.status, StatusCode::ACCEPTED);
}

#[tokio::test]
async fn a_current_code_proves_a_removal() {
    let install = install().await;
    let (session, enrolled) = signed_in_with_totp(&install).await;
    let removed = remove_proven_by_code(&install, &session, &enrolled).await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{}", removed.body);
}

#[tokio::test]
async fn a_wrong_code_proves_nothing() {
    let install = install().await;
    let (session, enrolled) = signed_in_with_totp(&install).await;
    let refused = remove_with_code(&install, &session, &enrolled, "000000").await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_code_already_used_proves_nothing() {
    let install = install().await;
    let (session, enrolled) = signed_in_with_totp(&install).await;
    let code = code_for_the_step_after(&enrolled.secret, SystemTime::now());
    let issued = send(
        &install,
        request(
            "POST",
            "/api/second-factors/recovery-codes",
            Some(&session),
            Some(json!({ "code": code })),
        ),
    )
    .await;
    assert_eq!(issued.status, StatusCode::CREATED, "{}", issued.body);
    let replayed = remove_with_code(&install, &session, &enrolled, &code).await;
    assert_eq!(replayed.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn within_five_minutes_of_a_totp_second_step_no_further_proof_is_asked() {
    let install = install().await;
    let (name, enrolled) = principal_with_totp(&install).await;
    let session = signed_in_through_totp(&install, &name, &enrolled).await;
    let removed = remove_unproven(&install, &session, &enrolled).await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{}", removed.body);
}

#[tokio::test]
async fn past_five_minutes_after_the_second_step_proof_is_asked_again() {
    let install = install().await;
    let (name, enrolled) = principal_with_totp(&install).await;
    let session = signed_in_through_totp(&install, &name, &enrolled).await;
    age_second_step(&name, "5 minutes 1 second").await;
    let refused = remove_unproven(&install, &session, &enrolled).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn within_five_minutes_of_a_recovery_code_sign_in_the_lost_factor_is_removed_and_codes_reissued()
 {
    let install = install().await;
    let (name, lost) = principal_with_totp(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let session = recover(&install, &pending, &lost.recovery_codes()[0])
        .await
        .cookie
        .unwrap();
    let removed = remove_unproven(&install, &session, &lost).await;
    let reissued = issue_recovery_codes(&install, &session).await;
    assert_eq!(
        (removed.status, reissued.status),
        (StatusCode::NO_CONTENT, StatusCode::CREATED)
    );
}

#[tokio::test]
async fn issuing_recovery_codes_without_a_fresh_proof_is_refused_once_a_factor_is_enrolled() {
    let install = install().await;
    let (session, _) = signed_in_with_totp(&install).await;
    let refused = issue_recovery_codes(&install, &session).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(
        refused.body["affordances"]["proveWithTotp"],
        json!({ "method": "POST", "href": "/api/second-factors/recovery-codes" })
    );
}

#[tokio::test]
async fn a_principal_without_a_factor_issues_recovery_codes_without_proof() {
    let install = install().await;
    let session = signed_in(&install, &principal(&install).await).await;
    let issued = issue_recovery_codes(&install, &session).await;
    assert_eq!(issued.status, StatusCode::CREATED);
}

#[tokio::test]
async fn proving_shares_the_throttle_of_the_second_step() {
    let install = install().await;
    let (session, enrolled) = signed_in_with_totp(&install).await;
    for _ in 0..5 {
        remove_with_code(&install, &session, &enrolled, "000000").await;
    }
    let throttled = remove_proven_by_code(&install, &session, &enrolled).await;
    assert_eq!(throttled.status, StatusCode::TOO_MANY_REQUESTS);
}

async fn begin_enrolment(install: &Install, session: &str, code: Option<&str>) -> Answer {
    let body = code.map(|code| json!({ "code": code }));
    send(
        install,
        request("POST", "/api/second-factors/totp", Some(session), body),
    )
    .await
}

#[tokio::test]
async fn a_session_past_the_window_cannot_enrol_a_second_factor_without_a_code_from_the_first() {
    let install = install().await;
    let (name, enrolled) = principal_with_totp(&install).await;
    let session = signed_in_through_totp(&install, &name, &enrolled).await;
    age_second_step(&name, "6 minutes").await;
    let refused = begin_enrolment(&install, &session, None).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(
        refused.body["affordances"]["proveWithTotp"],
        json!({ "method": "POST", "href": "/api/second-factors/totp" })
    );
}

#[tokio::test]
async fn a_current_code_of_the_first_factor_proves_enrolling_a_second() {
    let install = install().await;
    let (session, enrolled) = signed_in_with_totp(&install).await;
    let code = code_for_the_step_after(&enrolled.secret, SystemTime::now());
    let begun = begin_enrolment(&install, &session, Some(&code)).await;
    assert_eq!(begun.status, StatusCode::CREATED, "{}", begun.body);
}

#[tokio::test]
async fn within_five_minutes_of_a_recovery_code_sign_in_a_new_phone_is_enrolled() {
    let install = install().await;
    let (name, codes) = principal_with_recovery_codes(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let session = recover(&install, &pending, &codes[0]).await.cookie.unwrap();
    let begun = begin_enrolment(&install, &session, None).await;
    assert_eq!(begun.status, StatusCode::CREATED, "{}", begun.body);
}

const ORIGIN: &str = "https://vauban.example";

async fn begin_passkey(install: &Install, session: &str, code: Option<&str>) -> Answer {
    let body = code.map(|code| json!({ "code": code }));
    send(
        install,
        request("POST", "/api/second-factors/passkeys", Some(session), body),
    )
    .await
}

async fn finish_passkey(install: &Install, session: &str, credential: Value) -> Answer {
    send(
        install,
        request(
            "POST",
            "/api/second-factors/passkeys/registration",
            Some(session),
            Some(credential),
        ),
    )
    .await
}

/// Enrols the software passkey for the principal the session belongs to.
async fn enrol_passkey(install: &Install, session: &str, passkey: &SoftPasskey) -> Answer {
    let begun = begin_passkey(install, session, None).await;
    assert_eq!(begun.status, StatusCode::OK, "{}", begun.body);
    let credential = passkey.register(&begun.body["options"], ORIGIN);
    finish_passkey(install, session, credential).await
}

/// A principal holding a passkey, signed in by password alone over five minutes ago: its name,
/// session and key.
async fn principal_with_passkey(install: &Install) -> (String, String, SoftPasskey) {
    let name = principal(install).await;
    let session = signed_in(install, &name).await;
    let passkey = SoftPasskey::counting();
    let enrolled = enrol_passkey(install, &session, &passkey).await;
    assert_eq!(enrolled.status, StatusCode::CREATED, "{}", enrolled.body);
    age_second_step(&name, "5 minutes").await;
    (name, session, passkey)
}

#[tokio::test]
async fn beginning_a_passkey_enrolment_asks_for_user_verification_and_no_attestation() {
    let install = install().await;
    let session = signed_in(&install, &principal(&install).await).await;
    let begun = begin_passkey(&install, &session, None).await;
    assert_eq!(begun.status, StatusCode::OK, "{}", begun.body);
    let options = &begun.body["options"]["publicKey"];
    assert_eq!(
        (
            &options["rp"]["id"],
            &options["authenticatorSelection"]["userVerification"],
            &options["attestation"],
        ),
        (&json!("vauban.example"), &json!("required"), &json!("none"))
    );
    assert_eq!(
        begun.body["finish"],
        json!({ "method": "POST", "href": "/api/second-factors/passkeys/registration" })
    );
}

#[tokio::test]
async fn a_passkey_is_enrolled_and_listed() {
    let install = install().await;
    let session = signed_in(&install, &principal(&install).await).await;
    let enrolled = enrol_passkey(&install, &session, &SoftPasskey::counting()).await;
    assert_eq!(enrolled.status, StatusCode::CREATED, "{}", enrolled.body);
    let listed = list_factors(&install, &session).await;
    assert_eq!(listed.body["passkeys"][0]["id"], enrolled.body["id"]);
    assert_eq!(
        listed.body["enrolPasskey"],
        json!({ "method": "POST", "href": "/api/second-factors/passkeys" })
    );
}

#[tokio::test]
async fn a_passkey_that_does_not_verify_its_user_is_refused() {
    let install = install().await;
    let session = signed_in(&install, &principal(&install).await).await;
    let passkey = SoftPasskey::not_verifying_its_user();
    let refused = enrol_passkey(&install, &session, &passkey).await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.body["type"], "urn:vauban:problem:passkey-refused");
}

#[tokio::test]
async fn a_registration_made_for_another_origin_is_refused() {
    let install = install().await;
    let session = signed_in(&install, &principal(&install).await).await;
    let begun = begin_passkey(&install, &session, None).await;
    let credential =
        SoftPasskey::counting().register(&begun.body["options"], "https://elsewhere.example");
    let refused = finish_passkey(&install, &session, credential).await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn a_registration_ceremony_is_used_once() {
    let install = install().await;
    let session = signed_in(&install, &principal(&install).await).await;
    let begun = begin_passkey(&install, &session, None).await;
    let passkey = SoftPasskey::counting();
    let credential = passkey.register(&begun.body["options"], ORIGIN);
    finish_passkey(&install, &session, credential.clone()).await;
    let again = finish_passkey(&install, &session, credential).await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
    assert_eq!(again.body["type"], "urn:vauban:problem:no-passkey-ceremony");
}

#[tokio::test]
async fn a_registration_ceremony_belongs_to_the_session_that_began_it() {
    let install = install().await;
    let name = principal(&install).await;
    let first = signed_in(&install, &name).await;
    let second = signed_in(&install, &name).await;
    let begun = begin_passkey(&install, &first, None).await;
    let credential = SoftPasskey::counting().register(&begun.body["options"], ORIGIN);
    let refused = finish_passkey(&install, &second, credential).await;
    assert_eq!(refused.status, StatusCode::NOT_FOUND);
}

/// Ages the principal's passkey ceremonies as the migration role: the application never updates
/// one's age.
async fn age_passkey_ceremonies(name: &str, age: &str) {
    let url =
        std::env::var("VAUBAN_MIGRATION_DATABASE_URL").unwrap_or_else(|_| MIGRATION.to_owned());
    let pool = PgPool::connect(&url)
        .await
        .expect("the migration role connects");
    sqlx::query(
        "UPDATE vauban.passkey_ceremony SET created_at = now() - $2::interval
         WHERE principal_id = (SELECT id FROM vauban.principal WHERE name = $1)",
    )
    .bind(name)
    .bind(age)
    .execute(&pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn a_registration_ceremony_ends_after_five_minutes() {
    let install = install().await;
    let name = principal(&install).await;
    let session = signed_in(&install, &name).await;
    let begun = begin_passkey(&install, &session, None).await;
    let credential = SoftPasskey::counting().register(&begun.body["options"], ORIGIN);
    age_passkey_ceremonies(&name, "5 minutes").await;
    let refused = finish_passkey(&install, &session, credential).await;
    assert_eq!(refused.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn maintenance_closes_the_passkey_ceremonies_past_five_minutes() {
    let install = install().await;
    let name = principal(&install).await;
    let session = signed_in(&install, &name).await;
    begin_passkey(&install, &session, None).await;
    age_passkey_ceremonies(&name, "5 minutes").await;
    close_ended_passkey_ceremonies(&PostgresPasskeyCeremonies::new(install.pool.clone()))
        .await
        .unwrap();
    let (left,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM passkey_ceremony
         WHERE principal_id = (SELECT id FROM principal WHERE name = $1)",
    )
    .bind(&name)
    .fetch_one(&install.pool)
    .await
    .unwrap();
    assert_eq!(left, 0);
}

#[tokio::test]
async fn a_registration_excludes_the_passkeys_the_principal_holds() {
    let install = install().await;
    let (name, enrolled) = principal_with_totp(&install).await;
    let session = signed_in_through_totp(&install, &name, &enrolled).await;
    let passkey = SoftPasskey::counting();
    enrol_passkey(&install, &session, &passkey).await;
    let begun = begin_passkey(&install, &session, None).await;
    let excluded = &begun.body["options"]["publicKey"]["excludeCredentials"];
    assert_eq!(excluded[0]["id"], passkey.credential_id_text());
}

#[tokio::test]
async fn enrolling_a_passkey_beside_a_factor_needs_a_fresh_proof() {
    let install = install().await;
    let (session, enrolled) = signed_in_with_totp(&install).await;
    let refused = begin_passkey(&install, &session, None).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    let code = code_for_the_step_after(&enrolled.secret, SystemTime::now());
    let begun = begin_passkey(&install, &session, Some(&code)).await;
    assert_eq!(begun.status, StatusCode::OK, "{}", begun.body);
}

#[tokio::test]
async fn a_principal_holding_only_a_passkey_proves_it_before_enrolling_a_totp_factor() {
    let install = install().await;
    let (_, session, _) = principal_with_passkey(&install).await;
    let refused = begin_enrolment(&install, &session, None).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert!(refused.body["affordances"].get("proveWithTotp").is_none());
}

#[tokio::test]
async fn a_principal_holding_only_a_passkey_proves_it_before_issuing_recovery_codes() {
    let install = install().await;
    let (_, session, _) = principal_with_passkey(&install).await;
    let refused = issue_recovery_codes(&install, &session).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn without_a_public_url_passkeys_are_unavailable() {
    let install = install_with_settings(NEW_KEY, None).await;
    let session = signed_in(&install, &principal(&install).await).await;
    let begun = begin_passkey(&install, &session, None).await;
    assert_eq!(begun.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(begun.body["type"], "urn:vauban:problem:passkey-unavailable");
}

#[tokio::test]
async fn a_reset_removes_the_principal_s_passkeys() {
    let install = install().await;
    let (name, _, _) = principal_with_passkey(&install).await;
    let (_, administrator) = administrator(&install).await;
    reset(&install, Some(&administrator), &name).await;
    let session = signed_in(&install, &name).await;
    let listed = list_factors(&install, &session).await;
    assert_eq!(listed.body["passkeys"], json!([]));
}

#[tokio::test]
async fn enrolling_a_passkey_is_audited_as_the_principal_writing_its_own_credentials() {
    let install = install().await;
    let (name, _, _) = principal_with_passkey(&install).await;
    assert_eq!(
        audited(&install, &name).await,
        [
            written_by_itself("passkey_enrolled"),
            written_by_itself("recovery_codes_issued")
        ]
    );
}

async fn remove_passkey(install: &Install, session: &str, id: &Value) -> Answer {
    let uri = format!("/api/second-factors/passkeys/{}", id.as_str().unwrap());
    send(install, request("DELETE", &uri, Some(session), None)).await
}

/// A principal holding a TOTP factor and a passkey, in a session fresh from its TOTP second
/// step: the session, and the passkey's id.
async fn fresh_with_totp_and_passkey(install: &Install) -> (String, String, Value) {
    let (name, enrolled) = principal_with_totp(install).await;
    let session = signed_in_through_totp(install, &name, &enrolled).await;
    let passkey = enrol_passkey(install, &session, &SoftPasskey::counting()).await;
    (name, session, passkey.body["id"].clone())
}

#[tokio::test]
async fn each_passkey_is_listed_with_how_to_remove_it() {
    let install = install().await;
    let session = signed_in(&install, &principal(&install).await).await;
    let enrolled = enrol_passkey(&install, &session, &SoftPasskey::counting()).await;
    let listed = list_factors(&install, &session).await;
    let id = enrolled.body["id"].as_str().unwrap();
    assert_eq!(
        listed.body["passkeys"][0]["remove"],
        json!({ "method": "DELETE", "href": format!("/api/second-factors/passkeys/{id}") })
    );
}

#[tokio::test]
async fn within_five_minutes_of_the_second_step_a_passkey_is_removed() {
    let install = install().await;
    let (_, session, id) = fresh_with_totp_and_passkey(&install).await;
    let removed = remove_passkey(&install, &session, &id).await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{}", removed.body);
    let listed = list_factors(&install, &session).await;
    assert_eq!(listed.body["passkeys"], json!([]));
}

#[tokio::test]
async fn removing_a_passkey_without_a_fresh_proof_is_refused() {
    let install = install().await;
    let (_, session, _) = principal_with_passkey(&install).await;
    let listed = list_factors(&install, &session).await;
    let id = listed.body["passkeys"][0]["id"].clone();
    let refused = remove_passkey(&install, &session, &id).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    let listed = list_factors(&install, &session).await;
    assert_eq!(listed.body["passkeys"][0]["id"], id);
}

#[tokio::test]
async fn a_principal_cannot_remove_another_s_passkey() {
    let install = install().await;
    let (_, _, id) = fresh_with_totp_and_passkey(&install).await;
    let other = signed_in(&install, &principal(&install).await).await;
    let refused = remove_passkey(&install, &other, &id).await;
    assert_eq!(refused.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn removing_a_passkey_is_audited_as_the_principal_writing_its_own_credentials() {
    let install = install().await;
    let (name, session, id) = fresh_with_totp_and_passkey(&install).await;
    remove_passkey(&install, &session, &id).await;
    let recorded = audited(&install, &name).await;
    assert_eq!(recorded.last(), Some(&written_by_itself("passkey_removed")));
}

/// Asks the pending session's passkey challenge, and answers its options.
async fn passkey_challenge(install: &Install, pending: &str) -> Answer {
    send(
        install,
        request(
            "POST",
            "/api/session/passkey-challenge",
            Some(pending),
            None,
        ),
    )
    .await
}

async fn answer_passkey(install: &Install, pending: &str, assertion: Value) -> Answer {
    send(
        install,
        request(
            "POST",
            "/api/session/passkey",
            Some(pending),
            Some(assertion),
        ),
    )
    .await
}

/// Signs in through the passkey second step, answering the challenge from `origin`.
async fn sign_in_with_passkey_from(
    install: &Install,
    name: &str,
    passkey: &mut SoftPasskey,
    origin: &str,
) -> Answer {
    let pending = sign_in(install, name).await.cookie.unwrap();
    let challenge = passkey_challenge(install, &pending).await;
    assert_eq!(challenge.status, StatusCode::OK, "{}", challenge.body);
    let assertion = passkey.assert(&challenge.body["options"], origin);
    answer_passkey(install, &pending, assertion).await
}

async fn sign_in_with_passkey(install: &Install, name: &str, passkey: &mut SoftPasskey) -> Answer {
    sign_in_with_passkey_from(install, name, passkey, ORIGIN).await
}

/// A principal holding the passkey given, signed out: its name.
async fn principal_holding(install: &Install, passkey: &SoftPasskey) -> String {
    let name = principal(install).await;
    let session = signed_in(install, &name).await;
    let enrolled = enrol_passkey(install, &session, passkey).await;
    assert_eq!(enrolled.status, StatusCode::CREATED, "{}", enrolled.body);
    name
}

#[tokio::test]
async fn a_principal_holding_only_a_passkey_is_left_pending_it() {
    let install = install().await;
    let (name, _, _) = principal_with_passkey(&install).await;
    let pending = sign_in(&install, &name).await;
    assert_eq!(pending.status, StatusCode::ACCEPTED);
    assert_eq!(
        pending.body["affordances"]["usePasskey"],
        json!({ "method": "POST", "href": "/api/session/passkey-challenge" })
    );
    assert!(pending.body["affordances"].get("verifyTotp").is_none());
}

#[tokio::test]
async fn the_challenge_offers_the_principal_s_passkeys_and_where_to_answer() {
    let install = install().await;
    let passkey = SoftPasskey::counting();
    let name = principal_holding(&install, &passkey).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let challenge = passkey_challenge(&install, &pending).await;
    let options = &challenge.body["options"]["publicKey"];
    assert_eq!(
        (
            &options["allowCredentials"][0]["id"],
            &options["userVerification"]
        ),
        (&json!(passkey.credential_id_text()), &json!("required"))
    );
    assert_eq!(
        challenge.body["verify"],
        json!({ "method": "POST", "href": "/api/session/passkey" })
    );
}

#[tokio::test]
async fn a_passkey_completes_the_session_under_a_new_secret() {
    let install = install().await;
    let mut passkey = SoftPasskey::counting();
    let name = principal_holding(&install, &passkey).await;
    let completed = sign_in_with_passkey(&install, &name, &mut passkey).await;
    assert_eq!(completed.status, StatusCode::CREATED, "{}", completed.body);
    let session = completed.cookie.unwrap();
    assert_eq!(
        read_session(&install, &session).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_counter_that_goes_backwards_refuses_the_sign_in() {
    let install = install().await;
    let mut passkey = SoftPasskey::counting();
    let name = principal_holding(&install, &passkey).await;
    sign_in_with_passkey(&install, &name, &mut passkey).await;
    sign_in_with_passkey(&install, &name, &mut passkey).await;
    passkey.rewind_to(0);
    let refused = sign_in_with_passkey(&install, &name, &mut passkey).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        refused.body["type"],
        "urn:vauban:problem:second-factor-refused"
    );
}

#[tokio::test]
async fn two_sign_ins_answered_with_the_same_counter_complete_once() {
    let install = install().await;
    let mut passkey = SoftPasskey::counting();
    let name = principal_holding(&install, &passkey).await;
    let first = sign_in(&install, &name).await.cookie.unwrap();
    let second = sign_in(&install, &name).await.cookie.unwrap();
    let first_challenge = passkey_challenge(&install, &first).await;
    let second_challenge = passkey_challenge(&install, &second).await;
    let first_answer = passkey.assert(&first_challenge.body["options"], ORIGIN);
    passkey.rewind_to(0);
    let second_answer = passkey.assert(&second_challenge.body["options"], ORIGIN);
    let completed = answer_passkey(&install, &first, first_answer).await;
    let refused = answer_passkey(&install, &second, second_answer).await;
    assert_eq!(
        (completed.status, refused.status),
        (StatusCode::CREATED, StatusCode::UNAUTHORIZED)
    );
}

#[tokio::test]
async fn an_authenticator_that_never_counts_signs_in_again_and_again() {
    let install = install().await;
    let mut passkey = SoftPasskey::never_counting();
    let name = principal_holding(&install, &passkey).await;
    let first = sign_in_with_passkey(&install, &name, &mut passkey).await;
    let second = sign_in_with_passkey(&install, &name, &mut passkey).await;
    assert_eq!(
        (first.status, second.status),
        (StatusCode::CREATED, StatusCode::CREATED)
    );
}

#[tokio::test]
async fn an_answer_that_does_not_verify_the_user_is_refused() {
    let install = install().await;
    let mut passkey = SoftPasskey::counting();
    let name = principal_holding(&install, &passkey).await;
    passkey.stop_verifying_its_user();
    let refused = sign_in_with_passkey(&install, &name, &mut passkey).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_answer_made_for_another_origin_is_refused() {
    let install = install().await;
    let mut passkey = SoftPasskey::counting();
    let name = principal_holding(&install, &passkey).await;
    let refused =
        sign_in_with_passkey_from(&install, &name, &mut passkey, "https://elsewhere.example").await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn another_principal_s_passkey_is_refused() {
    let install = install().await;
    let mut theirs = SoftPasskey::counting();
    principal_holding(&install, &theirs).await;
    let name = principal_holding(&install, &SoftPasskey::counting()).await;
    let refused = sign_in_with_passkey(&install, &name, &mut theirs).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_passkey_challenge_is_answered_once() {
    let install = install().await;
    let mut passkey = SoftPasskey::counting();
    let name = principal_holding(&install, &passkey).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let challenge = passkey_challenge(&install, &pending).await;
    let wrong = SoftPasskey::counting().assert(&challenge.body["options"], ORIGIN);
    answer_passkey(&install, &pending, wrong).await;
    let right = passkey.assert(&challenge.body["options"], ORIGIN);
    let refused = answer_passkey(&install, &pending, right).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_passkey_challenge_belongs_to_the_pending_session_that_asked_it() {
    let install = install().await;
    let mut passkey = SoftPasskey::counting();
    let name = principal_holding(&install, &passkey).await;
    let asked = sign_in(&install, &name).await.cookie.unwrap();
    let other = sign_in(&install, &name).await.cookie.unwrap();
    let challenge = passkey_challenge(&install, &asked).await;
    let answer = passkey.assert(&challenge.body["options"], ORIGIN);
    let refused = answer_passkey(&install, &other, answer).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_passkey_challenge_ends_after_five_minutes() {
    let install = install().await;
    let mut passkey = SoftPasskey::counting();
    let name = principal_holding(&install, &passkey).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let challenge = passkey_challenge(&install, &pending).await;
    age_passkey_ceremonies(&name, "5 minutes").await;
    let answer = passkey.assert(&challenge.body["options"], ORIGIN);
    let refused = answer_passkey(&install, &pending, answer).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn after_five_wrong_codes_a_passkey_waits_too() {
    let install = install().await;
    let mut passkey = SoftPasskey::counting();
    let name = principal_holding(&install, &passkey).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let challenge = passkey_challenge(&install, &pending).await;
    for _ in 0..5 {
        complete(&install, &pending, "000000").await;
    }
    let answer = passkey.assert(&challenge.body["options"], ORIGIN);
    let throttled = answer_passkey(&install, &pending, answer).await;
    assert_eq!(throttled.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn signing_in_with_a_passkey_is_audited_as_the_principal_writing_its_own_credentials() {
    let install = install().await;
    let mut passkey = SoftPasskey::counting();
    let name = principal_holding(&install, &passkey).await;
    sign_in_with_passkey(&install, &name, &mut passkey).await;
    assert_eq!(
        audited(&install, &name).await,
        [
            written_by_itself("passkey_enrolled"),
            written_by_itself("recovery_codes_issued"),
            written_by_itself("passkey_used")
        ]
    );
}

#[tokio::test]
async fn within_five_minutes_of_a_passkey_second_step_no_further_proof_is_asked() {
    let install = install().await;
    let mut passkey = SoftPasskey::counting();
    let name = principal_holding(&install, &passkey).await;
    let session = sign_in_with_passkey(&install, &name, &mut passkey)
        .await
        .cookie
        .unwrap();
    let issued = issue_recovery_codes(&install, &session).await;
    assert_eq!(issued.status, StatusCode::CREATED, "{}", issued.body);
}

async fn passkey_proof_challenge(install: &Install, session: &str) -> Answer {
    send(
        install,
        request(
            "POST",
            "/api/second-factors/passkey-proof-challenge",
            Some(session),
            None,
        ),
    )
    .await
}

async fn prove_with_passkey(install: &Install, session: &str, passkey: &mut SoftPasskey) -> Answer {
    let challenge = passkey_proof_challenge(install, session).await;
    assert_eq!(challenge.status, StatusCode::OK, "{}", challenge.body);
    assert_eq!(
        challenge.body["verify"],
        json!({ "method": "POST", "href": "/api/second-factors/passkey-proof" })
    );
    let assertion = passkey.assert(&challenge.body["options"], ORIGIN);
    send(
        install,
        request(
            "POST",
            "/api/second-factors/passkey-proof",
            Some(session),
            Some(assertion),
        ),
    )
    .await
}

/// A session past its five-minute window, of a principal signed in through a passkey second
/// step.
async fn stale_session_through_passkey(install: &Install, passkey: &mut SoftPasskey) -> String {
    let name = principal_holding(install, passkey).await;
    let session = sign_in_with_passkey(install, &name, passkey)
        .await
        .cookie
        .unwrap();
    age_second_step(&name, "6 minutes").await;
    session
}

#[tokio::test]
async fn a_change_refused_for_want_of_proof_offers_the_passkey_to_prove_it() {
    let install = install().await;
    let session = stale_session_through_passkey(&install, &mut SoftPasskey::counting()).await;
    let refused = issue_recovery_codes(&install, &session).await;
    assert_eq!(
        refused.body["affordances"]["proveWithPasskey"],
        json!({ "method": "POST", "href": "/api/second-factors/passkey-proof-challenge" })
    );
}

#[tokio::test]
async fn a_change_refused_to_a_totp_holder_offers_no_passkey() {
    let install = install().await;
    let (session, _) = signed_in_with_totp(&install).await;
    let refused = issue_recovery_codes(&install, &session).await;
    assert!(
        refused.body["affordances"]
            .get("proveWithPasskey")
            .is_none()
    );
}

#[tokio::test]
async fn a_passkey_proves_the_second_factor_for_the_next_five_minutes() {
    let install = install().await;
    let mut passkey = SoftPasskey::counting();
    let session = stale_session_through_passkey(&install, &mut passkey).await;
    let proven = prove_with_passkey(&install, &session, &mut passkey).await;
    assert_eq!(proven.status, StatusCode::NO_CONTENT, "{}", proven.body);
    let issued = issue_recovery_codes(&install, &session).await;
    assert_eq!(issued.status, StatusCode::CREATED, "{}", issued.body);
}

#[tokio::test]
async fn a_passkey_that_does_not_verify_the_user_proves_nothing() {
    let install = install().await;
    let mut passkey = SoftPasskey::counting();
    let session = stale_session_through_passkey(&install, &mut passkey).await;
    passkey.stop_verifying_its_user();
    let refused = prove_with_passkey(&install, &session, &mut passkey).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(
        refused.body["type"],
        "urn:vauban:problem:second-factor-refused"
    );
    let issued = issue_recovery_codes(&install, &session).await;
    assert_eq!(issued.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_passkey_proof_challenge_belongs_to_the_session_that_asked_it() {
    let install = install().await;
    let mut passkey = SoftPasskey::counting();
    let name = principal_holding(&install, &passkey).await;
    let asked = sign_in_with_passkey(&install, &name, &mut passkey)
        .await
        .cookie
        .unwrap();
    let other = sign_in_with_passkey(&install, &name, &mut passkey)
        .await
        .cookie
        .unwrap();
    age_second_step(&name, "6 minutes").await;
    let challenge = passkey_proof_challenge(&install, &asked).await;
    let assertion = passkey.assert(&challenge.body["options"], ORIGIN);
    let refused = send(
        &install,
        request(
            "POST",
            "/api/second-factors/passkey-proof",
            Some(&other),
            Some(assertion),
        ),
    )
    .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn proving_with_a_passkey_shares_the_throttle_of_the_second_step() {
    let install = install().await;
    let mut passkey = SoftPasskey::counting();
    let session = stale_session_through_passkey(&install, &mut passkey).await;
    for _ in 0..5 {
        send(
            &install,
            request(
                "POST",
                "/api/second-factors/recovery-codes",
                Some(&session),
                Some(json!({ "code": "000000" })),
            ),
        )
        .await;
    }
    let throttled = prove_with_passkey(&install, &session, &mut passkey).await;
    assert_eq!(throttled.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn proving_with_a_passkey_is_audited_as_the_principal_writing_its_own_credentials() {
    let install = install().await;
    let mut passkey = SoftPasskey::counting();
    let name = principal_holding(&install, &passkey).await;
    let session = sign_in_with_passkey(&install, &name, &mut passkey)
        .await
        .cookie
        .unwrap();
    age_second_step(&name, "6 minutes").await;
    prove_with_passkey(&install, &session, &mut passkey).await;
    let recorded = audited(&install, &name).await;
    assert_eq!(
        recorded,
        [
            written_by_itself("passkey_enrolled"),
            written_by_itself("recovery_codes_issued"),
            written_by_itself("passkey_used"),
            written_by_itself("passkey_used")
        ]
    );
}

async fn rename(install: &Install, session: &str, affordance: &Value, name: &str) -> Answer {
    assert_eq!(affordance["method"], "PUT", "{affordance}");
    let href = affordance["href"].as_str().expect("an affordance's href");
    send(
        install,
        request("PUT", href, Some(session), Some(json!({ "name": name }))),
    )
    .await
}

#[tokio::test]
async fn a_one_time_code_factor_is_listed_unnamed_with_how_to_name_it() {
    let install = install().await;
    let session = signed_in(&install, &principal(&install).await).await;
    let enrolled = enrol(&install, &session).await;
    let listed = list_factors(&install, &session).await;
    let factor = &listed.body["totp"][0];
    assert_eq!(factor["name"], Value::Null);
    assert_eq!(
        factor["rename"],
        json!({ "method": "PUT", "href": format!("/api/second-factors/totp/{}/name", enrolled.factor) })
    );
}

#[tokio::test]
async fn a_one_time_code_factor_named_is_listed_by_its_name() {
    let install = install().await;
    let session = signed_in(&install, &principal(&install).await).await;
    enrol(&install, &session).await;
    let listed = list_factors(&install, &session).await;
    let renamed = rename(
        &install,
        &session,
        &listed.body["totp"][0]["rename"],
        " Phone ",
    )
    .await;
    assert_eq!(renamed.status, StatusCode::NO_CONTENT, "{}", renamed.body);
    let listed = list_factors(&install, &session).await;
    assert_eq!(listed.body["totp"][0]["name"], "Phone");
}

#[tokio::test]
async fn a_passkey_named_is_listed_by_its_name() {
    let install = install().await;
    let session = signed_in(&install, &principal(&install).await).await;
    enrol_passkey(&install, &session, &SoftPasskey::counting()).await;
    let listed = list_factors(&install, &session).await;
    assert_eq!(listed.body["passkeys"][0]["name"], Value::Null);
    let renamed = rename(
        &install,
        &session,
        &listed.body["passkeys"][0]["rename"],
        "Work YubiKey",
    )
    .await;
    assert_eq!(renamed.status, StatusCode::NO_CONTENT, "{}", renamed.body);
    let listed = list_factors(&install, &session).await;
    assert_eq!(listed.body["passkeys"][0]["name"], "Work YubiKey");
}

#[tokio::test]
async fn a_name_of_control_characters_is_refused_and_the_factor_keeps_its_name() {
    let install = install().await;
    let session = signed_in(&install, &principal(&install).await).await;
    enrol(&install, &session).await;
    let listed = list_factors(&install, &session).await;
    let affordance = listed.body["totp"][0]["rename"].clone();
    rename(&install, &session, &affordance, "Phone").await;
    let refused = rename(&install, &session, &affordance, "Pho\nne").await;
    assert_eq!(
        refused.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        refused.body
    );
    assert_eq!(
        refused.body["type"],
        "urn:vauban:problem:factor-name-invalid"
    );
    let listed = list_factors(&install, &session).await;
    assert_eq!(listed.body["totp"][0]["name"], "Phone");
}

#[tokio::test]
async fn a_principal_cannot_name_another_s_passkey() {
    let install = install().await;
    let owner = signed_in(&install, &principal(&install).await).await;
    enrol_passkey(&install, &owner, &SoftPasskey::counting()).await;
    let listed = list_factors(&install, &owner).await;
    let affordance = listed.body["passkeys"][0]["rename"].clone();
    let other = signed_in(&install, &principal(&install).await).await;
    let refused = rename(&install, &other, &affordance, "Mine now").await;
    assert_eq!(refused.status, StatusCode::NOT_FOUND, "{}", refused.body);
    let listed = list_factors(&install, &owner).await;
    assert_eq!(listed.body["passkeys"][0]["name"], Value::Null);
}

#[tokio::test]
async fn naming_a_factor_is_audited_as_the_principal_writing_its_own_credentials() {
    let install = install().await;
    let (name, session, _) = fresh_with_totp_and_passkey(&install).await;
    let listed = list_factors(&install, &session).await;
    rename(
        &install,
        &session,
        &listed.body["totp"][0]["rename"],
        "Phone",
    )
    .await;
    rename(
        &install,
        &session,
        &listed.body["passkeys"][0]["rename"],
        "Key",
    )
    .await;
    let recorded = audited(&install, &name).await;
    assert_eq!(
        recorded[recorded.len() - 2..],
        [
            written_by_itself("totp_renamed"),
            written_by_itself("passkey_renamed")
        ]
    );
}

#[tokio::test]
async fn a_principal_cannot_name_another_s_one_time_code_factor() {
    let install = install().await;
    let owner = signed_in(&install, &principal(&install).await).await;
    enrol(&install, &owner).await;
    let listed = list_factors(&install, &owner).await;
    let affordance = listed.body["totp"][0]["rename"].clone();
    let other = signed_in(&install, &principal(&install).await).await;
    let refused = rename(&install, &other, &affordance, "Mine now").await;
    assert_eq!(refused.status, StatusCode::NOT_FOUND, "{}", refused.body);
    let listed = list_factors(&install, &owner).await;
    assert_eq!(listed.body["totp"][0]["name"], Value::Null);
}

fn re_enrolment_invited_with(codes_left: u64) -> Value {
    json!({
        "recoveryCodesLeft": codes_left,
        "secondFactors": { "method": "GET", "href": "/api/second-factors" }
    })
}

#[tokio::test]
async fn a_recovery_code_sign_in_answers_with_an_invitation_to_enrol_again() {
    let install = install().await;
    let (name, codes) = principal_with_recovery_codes(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let completed = recover(&install, &pending, &codes[0]).await;
    assert_eq!(completed.body["reEnrolment"], re_enrolment_invited_with(9));
}

#[tokio::test]
async fn a_session_begun_with_a_recovery_code_keeps_inviting_to_enrol_again() {
    let install = install().await;
    let (name, codes) = principal_with_recovery_codes(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let session = recover(&install, &pending, &codes[0]).await.cookie.unwrap();
    let read = read_session(&install, &session).await;
    assert_eq!(read.body["reEnrolment"], re_enrolment_invited_with(9));
}

#[tokio::test]
async fn a_session_begun_with_a_one_time_code_invites_nothing() {
    let install = install().await;
    let (name, enrolled) = principal_with_totp(&install).await;
    let session = signed_in_through_totp(&install, &name, &enrolled).await;
    let read = read_session(&install, &session).await;
    assert_eq!(read.body["reEnrolment"], Value::Null);
}

#[tokio::test]
async fn enrolling_a_passkey_ends_the_invitation_to_enrol_again() {
    let install = install().await;
    let (name, codes) = principal_with_recovery_codes(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let session = recover(&install, &pending, &codes[0]).await.cookie.unwrap();
    let enrolled = enrol_passkey(&install, &session, &SoftPasskey::counting()).await;
    assert_eq!(enrolled.status, StatusCode::CREATED, "{}", enrolled.body);
    let read = read_session(&install, &session).await;
    assert_eq!(read.body["reEnrolment"], Value::Null);
}

#[tokio::test]
async fn enrolling_a_one_time_code_factor_ends_the_invitation_to_enrol_again() {
    let install = install().await;
    let (name, codes) = principal_with_recovery_codes(&install).await;
    let pending = sign_in(&install, &name).await.cookie.unwrap();
    let session = recover(&install, &pending, &codes[0]).await.cookie.unwrap();
    enrol(&install, &session).await;
    let read = read_session(&install, &session).await;
    assert_eq!(read.body["reEnrolment"], Value::Null);
}
