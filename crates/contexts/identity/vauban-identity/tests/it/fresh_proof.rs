//! Actions that outlive the session, or widen who may act, take a session proven in the last
//! five minutes; every completed sign-in starts proven.

use std::net::SocketAddr;
use std::time::SystemTime;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use vauban_identity::application::{
    DeclaredRepository, IdentityStoreError, LocalAuthorisation, RepositoryDirectory,
    appoint_install_administrator, bootstrap_principal,
};
use vauban_identity::domain::{Password, SessionLifetime, TimeStep, TotpKeyring, TotpSecret};
use vauban_identity::infrastructure::audit::PostgresAudit;
use vauban_identity::infrastructure::http::{
    self, InvitationsApi, PasswordResetsApi, RecoveryApi, SecondFactorPolicyApi,
    SecondFactorResetApi, SecondFactorsApi, SessionApi, SessionProofApi, SignUpApi, TokensApi,
    TrustedProxies,
};
use vauban_identity::infrastructure::passwords::Argon2Passwords;
use vauban_identity::infrastructure::postgres::{
    PostgresGrants, PostgresInvitations, PostgresPasskeyCeremonies, PostgresPasskeys,
    PostgresPasswordResets, PostgresPendingSessions, PostgresPrincipals, PostgresRecoveryCodes,
    PostgresSecondFactorPolicy, PostgresSecondFactorReset, PostgresSessions,
    PostgresSignInThrottle, PostgresSignUps, PostgresTokens, PostgresTotpFactors,
};

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const AUDIT_WRITER: &str = "postgres://vauban_audit_writer:audit_pw@localhost:5432/vauban";
const MIGRATION: &str = "postgres://vauban_migration:migration_pw@localhost:5432/vauban";
const PASSWORD: &str = "correct horse battery staple";
const KEYS: &str = "new=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI";
const PROOF: &str = "/api/session/proof";

async fn connect(variable: &str, local: &str) -> PgPool {
    let url = std::env::var(variable).unwrap_or_else(|_| local.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// No repository is declared: a token in these specs is scoped to everything.
struct NoRepositories;

impl RepositoryDirectory for NoRepositories {
    async fn id_of(&self, _: &str) -> Result<Option<uuid::Uuid>, IdentityStoreError> {
        Ok(None)
    }

    async fn name_of(&self, _: uuid::Uuid) -> Result<Option<String>, IdentityStoreError> {
        Ok(None)
    }

    async fn declared(&self) -> Result<Vec<DeclaredRepository>, IdentityStoreError> {
        Ok(Vec::new())
    }
}

struct Install {
    app: Router,
    pool: PgPool,
    client: SocketAddr,
}

async fn install() -> Install {
    let pool = connect("DATABASE_URL", APP).await;
    let audit = connect("VAUBAN_AUDIT_DATABASE_URL", AUDIT_WRITER).await;
    let keyring: TotpKeyring = KEYS.parse().unwrap();
    let authorisation = || LocalAuthorisation::new(PostgresGrants::new(pool.clone()));
    let lifetime = SessionLifetime::default();
    let session = SessionApi::new(
        PostgresPrincipals::new(pool.clone()),
        PostgresSessions::new(pool.clone()),
        Argon2Passwords::new(4),
        PostgresSignInThrottle::new(pool.clone()),
        lifetime,
        TrustedProxies::default(),
    )
    .challenging_second_factors(
        PostgresPendingSessions::new(pool.clone()),
        PostgresTotpFactors::new(pool.clone()),
        PostgresPasskeys::new(pool.clone()),
        keyring.clone(),
    );
    let session_proof = SessionProofApi::new(
        PostgresSessions::new(pool.clone()),
        lifetime,
        PostgresPrincipals::new(pool.clone()),
        Argon2Passwords::new(4),
        PostgresTotpFactors::new(pool.clone()),
        keyring.clone(),
        PostgresSignInThrottle::new(pool.clone()),
        authorisation(),
        PostgresAudit::new(audit.clone()),
        TrustedProxies::default(),
    );
    let second_factors = SecondFactorsApi::new(
        PostgresSessions::new(pool.clone()),
        lifetime,
        PostgresTotpFactors::new(pool.clone()),
        keyring,
        PostgresRecoveryCodes::new(pool.clone()),
        PostgresSignInThrottle::new(pool.clone()),
        authorisation(),
        PostgresAudit::new(audit.clone()),
    )
    .enrolling_passkeys(
        PostgresPasskeys::new(pool.clone()),
        PostgresPasskeyCeremonies::new(pool.clone()),
        None,
    );
    let recovery = RecoveryApi::new(
        PostgresPendingSessions::new(pool.clone()),
        PostgresSessions::new(pool.clone()),
        PostgresSignInThrottle::new(pool.clone()),
        PostgresRecoveryCodes::new(pool.clone()),
        authorisation(),
        PostgresAudit::new(audit.clone()),
    );
    let tokens = TokensApi::new(
        PostgresSessions::new(pool.clone()),
        lifetime,
        PostgresPrincipals::new(pool.clone()),
        PostgresTokens::new(pool.clone()),
        authorisation(),
        PostgresAudit::new(audit.clone()),
        NoRepositories,
    );
    let invitations = InvitationsApi::new(
        PostgresSessions::new(pool.clone()),
        lifetime,
        PostgresInvitations::new(pool.clone()),
        Argon2Passwords::new(4),
        PostgresSignInThrottle::new(pool.clone()),
        authorisation(),
        PostgresAudit::new(audit.clone()),
        TrustedProxies::default(),
    );
    let password_resets = PasswordResetsApi::new(
        PostgresSessions::new(pool.clone()),
        lifetime,
        PostgresPasswordResets::new(pool.clone()),
        Argon2Passwords::new(4),
        PostgresSignInThrottle::new(pool.clone()),
        authorisation(),
        PostgresAudit::new(audit.clone()),
        TrustedProxies::default(),
    );
    let sign_up = SignUpApi::new(
        PostgresSessions::new(pool.clone()),
        lifetime,
        PostgresSignUps::new(pool.clone()),
        Argon2Passwords::new(4),
        PostgresSignInThrottle::new(pool.clone()),
        authorisation(),
        PostgresAudit::new(audit.clone()),
        TrustedProxies::default(),
    );
    let reset = SecondFactorResetApi::new(
        PostgresSessions::new(pool.clone()),
        lifetime,
        PostgresPrincipals::new(pool.clone()),
        PostgresSecondFactorReset::new(pool.clone()),
        authorisation(),
        PostgresAudit::new(audit.clone()),
    );
    let policy = SecondFactorPolicyApi::new(
        PostgresSessions::new(pool.clone()),
        lifetime,
        PostgresSecondFactorPolicy::new(pool.clone()),
        authorisation(),
        PostgresAudit::new(audit.clone()),
    );
    Install {
        app: crate::as_assembled(
            http::router(session)
                .merge(http::second_factors_router(second_factors))
                .merge(http::session_proof_router(session_proof))
                .merge(http::recovery_router(recovery))
                .merge(http::tokens_router(tokens))
                .merge(http::invitations_router(invitations))
                .merge(http::password_resets_router(password_resets))
                .merge(http::sign_up_router(sign_up))
                .merge(http::second_factor_reset_router(reset))
                .merge(http::second_factor_policy_router(policy)),
        ),
        pool,
        client: a_client_of_its_own(),
    }
}

/// A unique local IPv6 /64, which the throttle counts as one client.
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

struct Answer {
    status: StatusCode,
    cookie: Option<String>,
    body: Value,
}

impl Install {
    async fn send(
        &self,
        method: &str,
        uri: &str,
        cookie: Option<&str>,
        body: Option<Value>,
    ) -> Answer {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("sec-fetch-site", "same-origin")
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(cookie) = cookie {
            builder = builder.header(header::COOKIE, cookie);
        }
        let body = body.map_or_else(Body::empty, |body| Body::from(body.to_string()));
        let mut request = builder.body(body).unwrap();
        request.extensions_mut().insert(ConnectInfo(self.client));
        let response = self.app.clone().oneshot(request).await.unwrap();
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

    async fn principal(&self) -> String {
        let name = format!("quinn-{}", uuid::Uuid::now_v7().simple());
        bootstrap_principal(
            &PostgresPrincipals::new(self.pool.clone()),
            &Argon2Passwords::new(1),
            &name.parse().unwrap(),
            &Password::new(PASSWORD.to_owned()),
        )
        .await
        .unwrap();
        name
    }

    async fn sign_in(&self, name: &str, password: &str) -> Answer {
        let body = json!({ "name": name, "password": password });
        self.send("POST", "/api/session", None, Some(body)).await
    }

    /// A principal of its own holding no second factor, signed in; its name and cookie.
    async fn signed_in(&self) -> (String, String) {
        let name = self.principal().await;
        let cookie = self
            .sign_in(&name, PASSWORD)
            .await
            .cookie
            .expect("a session");
        (name, cookie)
    }

    /// An install administrator of its own, signed in; its cookie.
    async fn administrator(&self) -> String {
        let (name, cookie) = self.signed_in().await;
        appoint_install_administrator(
            &PostgresPrincipals::new(self.pool.clone()),
            &PostgresGrants::new(self.pool.clone()),
            &name.parse().unwrap(),
        )
        .await
        .unwrap();
        cookie
    }

    /// Makes the principal's sessions last proven `age` ago, as the migration role: the
    /// application only ever proves one now.
    async fn age_proof(&self, name: &str, age: &str) {
        let migration = connect("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION).await;
        sqlx::query(
            "UPDATE vauban.session SET second_step_at = now() - $2::interval
             WHERE principal_id = (SELECT id FROM vauban.principal WHERE name = $1)",
        )
        .bind(name)
        .bind(age)
        .execute(&migration)
        .await
        .unwrap();
    }

    async fn mint(&self, cookie: &str) -> Answer {
        let body =
            json!({ "name": format!("ci-{}", uuid::Uuid::now_v7().simple()), "expiresInDays": 30 });
        self.send("POST", "/api/tokens", Some(cookie), Some(body))
            .await
    }

    async fn prove(&self, cookie: &str, proof: Value) -> Answer {
        self.send("POST", PROOF, Some(cookie), Some(proof)).await
    }

    /// Enrols a TOTP factor for the session's principal; answers its secret.
    async fn enrol_totp(&self, cookie: &str) -> String {
        let begun = self
            .send("POST", "/api/second-factors/totp", Some(cookie), None)
            .await;
        assert_eq!(begun.status, StatusCode::CREATED, "{}", begun.body);
        let secret = begun.body["secret"].as_str().unwrap().to_owned();
        let confirm = begun.body["confirm"]["href"].as_str().unwrap().to_owned();
        let code = code_of(&secret, SystemTime::now());
        let confirmed = self
            .send(
                "POST",
                &confirm,
                Some(cookie),
                Some(json!({ "code": code })),
            )
            .await;
        assert_eq!(
            confirmed.status,
            StatusCode::NO_CONTENT,
            "{}",
            confirmed.body
        );
        secret
    }

    async fn audited(&self, code: &str, actor: &str) -> Vec<(String, String)> {
        sqlx::query_as::<_, (String, String)>(
            "SELECT outcome, action FROM vauban.audit_record
             WHERE code = $1 AND actor = (SELECT id FROM vauban.principal WHERE name = $2)
             ORDER BY recorded_at",
        )
        .bind(code)
        .bind(actor)
        .fetch_all(&connect("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION).await)
        .await
        .unwrap()
    }
}

fn code_of(secret: &str, now: SystemTime) -> String {
    let bytes = totp_rs::Secret::try_from_base32(secret)
        .unwrap()
        .as_bytes()
        .to_vec();
    TotpSecret::from_bytes(bytes).code_at(TimeStep::at(now))
}

fn code_for_the_step_after(secret: &str) -> String {
    code_of(
        secret,
        SystemTime::now() + std::time::Duration::from_secs(30),
    )
}

fn is_proof_required(answer: &Answer) -> bool {
    answer.status == StatusCode::FORBIDDEN
        && answer.body["type"] == "urn:vauban:problem:second-factor-proof-required"
}

#[tokio::test]
async fn a_session_just_signed_in_with_a_password_mints_a_token() {
    let install = install().await;
    let (_, cookie) = install.signed_in().await;

    let minted = install.mint(&cookie).await;

    assert_eq!(minted.status, StatusCode::CREATED, "{}", minted.body);
}

#[tokio::test]
async fn refuses_to_mint_a_token_from_a_session_proven_over_five_minutes_ago() {
    let install = install().await;
    let (name, cookie) = install.signed_in().await;
    install.age_proof(&name, "6 minutes").await;

    let refused = install.mint(&cookie).await;

    assert!(is_proof_required(&refused), "{}", refused.body);
}

#[tokio::test]
async fn offers_the_password_as_proof_to_a_principal_holding_no_second_factor() {
    let install = install().await;
    let (name, cookie) = install.signed_in().await;
    install.age_proof(&name, "6 minutes").await;

    let refused = install.mint(&cookie).await;

    assert_eq!(
        refused.body["affordances"],
        json!({ "proveWithPassword": { "method": "POST", "href": PROOF } })
    );
}

#[tokio::test]
async fn the_password_proves_afresh_the_session_of_a_principal_holding_no_second_factor() {
    let install = install().await;
    let (name, cookie) = install.signed_in().await;
    install.age_proof(&name, "6 minutes").await;

    let proven = install
        .prove(&cookie, json!({ "password": PASSWORD }))
        .await;
    let minted = install.mint(&cookie).await;

    assert_eq!(proven.status, StatusCode::NO_CONTENT, "{}", proven.body);
    assert_eq!(minted.status, StatusCode::CREATED, "{}", minted.body);
}

#[tokio::test]
async fn refuses_to_enrol_a_first_second_factor_from_a_stale_session() {
    let install = install().await;
    let (name, cookie) = install.signed_in().await;
    install.age_proof(&name, "6 minutes").await;

    let refused = install
        .send("POST", "/api/second-factors/totp", Some(&cookie), None)
        .await;

    assert!(is_proof_required(&refused), "{}", refused.body);
}

#[tokio::test]
async fn offers_the_password_as_proof_before_a_first_second_factor_is_enrolled() {
    let install = install().await;
    let (name, cookie) = install.signed_in().await;
    install.age_proof(&name, "6 minutes").await;

    let refused = install
        .send("POST", "/api/second-factors/totp", Some(&cookie), None)
        .await;

    assert_eq!(
        refused.body["affordances"],
        json!({ "proveWithPassword": { "method": "POST", "href": PROOF } })
    );
}

#[tokio::test]
async fn enrols_a_first_second_factor_once_the_password_proves_the_session_afresh() {
    let install = install().await;
    let (name, cookie) = install.signed_in().await;
    install.age_proof(&name, "6 minutes").await;
    install
        .prove(&cookie, json!({ "password": PASSWORD }))
        .await;

    let begun = install
        .send("POST", "/api/second-factors/totp", Some(&cookie), None)
        .await;

    assert_eq!(begun.status, StatusCode::CREATED, "{}", begun.body);
}

#[tokio::test]
async fn a_session_just_signed_in_enrols_a_first_second_factor() {
    let install = install().await;
    let (_, cookie) = install.signed_in().await;

    let begun = install
        .send("POST", "/api/second-factors/totp", Some(&cookie), None)
        .await;

    assert_eq!(begun.status, StatusCode::CREATED, "{}", begun.body);
}

#[tokio::test]
async fn a_wrong_password_proves_nothing() {
    let install = install().await;
    let (name, cookie) = install.signed_in().await;
    install.age_proof(&name, "6 minutes").await;

    let refused = install
        .prove(&cookie, json!({ "password": "not the password" }))
        .await;
    let minted = install.mint(&cookie).await;

    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    assert!(is_proof_required(&minted), "{}", minted.body);
}

#[tokio::test]
async fn refuses_the_password_from_a_principal_holding_a_second_factor_as_any_refused_proof() {
    let install = install().await;
    let (name, cookie) = install.signed_in().await;
    install.enrol_totp(&cookie).await;
    install.age_proof(&name, "6 minutes").await;

    let right = install
        .prove(&cookie, json!({ "password": PASSWORD }))
        .await;
    let wrong = install
        .prove(&cookie, json!({ "password": "not the password" }))
        .await;

    assert_eq!(right.status, StatusCode::FORBIDDEN);
    assert_eq!(right.body, wrong.body);
}

#[tokio::test]
async fn offers_the_second_factors_held_as_proof() {
    let install = install().await;
    let (name, cookie) = install.signed_in().await;
    install.enrol_totp(&cookie).await;
    install.age_proof(&name, "6 minutes").await;

    let refused = install.mint(&cookie).await;

    assert_eq!(
        refused.body["affordances"],
        json!({ "proveWithTotp": { "method": "POST", "href": PROOF } })
    );
}

#[tokio::test]
async fn a_current_code_proves_the_session_afresh() {
    let install = install().await;
    let (name, cookie) = install.signed_in().await;
    let secret = install.enrol_totp(&cookie).await;
    install.age_proof(&name, "6 minutes").await;

    let proven = install
        .prove(&cookie, json!({ "code": code_for_the_step_after(&secret) }))
        .await;
    let minted = install.mint(&cookie).await;

    assert_eq!(proven.status, StatusCode::NO_CONTENT, "{}", proven.body);
    assert_eq!(minted.status, StatusCode::CREATED, "{}", minted.body);
}

#[tokio::test]
async fn a_completed_second_step_starts_the_session_fresh() {
    let install = install().await;
    let (name, cookie) = install.signed_in().await;
    let secret = install.enrol_totp(&cookie).await;
    let pending = install
        .sign_in(&name, PASSWORD)
        .await
        .cookie
        .expect("a pending session");
    let completed = install
        .send(
            "POST",
            "/api/session/totp",
            Some(&pending),
            Some(json!({ "code": code_for_the_step_after(&secret) })),
        )
        .await;
    let session = completed.cookie.expect("a session");

    let minted = install.mint(&session).await;

    assert_eq!(minted.status, StatusCode::CREATED, "{}", minted.body);
}

#[tokio::test]
async fn a_recovery_code_sign_in_starts_the_session_fresh() {
    let install = install().await;
    let (name, cookie) = install.signed_in().await;
    install.enrol_totp(&cookie).await;
    let issued = install
        .send(
            "POST",
            "/api/second-factors/recovery-codes",
            Some(&cookie),
            None,
        )
        .await;
    let code = issued.body["codes"][0]
        .as_str()
        .expect("a recovery code")
        .to_owned();
    let pending = install
        .sign_in(&name, PASSWORD)
        .await
        .cookie
        .expect("a pending session");
    let completed = install
        .send(
            "POST",
            "/api/session/recovery-code",
            Some(&pending),
            Some(json!({ "code": code })),
        )
        .await;
    let session = completed.cookie.expect("a session");

    let minted = install.mint(&session).await;

    assert_eq!(minted.status, StatusCode::CREATED, "{}", minted.body);
}

#[tokio::test]
async fn revoking_a_token_takes_no_fresh_proof() {
    let install = install().await;
    let (name, cookie) = install.signed_in().await;
    let minted = install.mint(&cookie).await;
    install.age_proof(&name, "6 minutes").await;
    let revoke = minted.body["token"]["affordances"]["revoke"]["href"]
        .as_str()
        .expect("a revoke affordance")
        .to_owned();

    let revoked = install.send("DELETE", &revoke, Some(&cookie), None).await;

    assert_eq!(revoked.status, StatusCode::NO_CONTENT, "{}", revoked.body);
}

/// An administrator's session proven over five minutes ago.
async fn stale_administrator(install: &Install) -> String {
    let cookie = install.administrator().await;
    let name = install
        .send("GET", "/api/session", Some(&cookie), None)
        .await
        .body["principal"]["name"]
        .as_str()
        .expect("the session names its principal")
        .to_owned();
    install.age_proof(&name, "6 minutes").await;
    cookie
}

#[tokio::test]
async fn refuses_to_create_a_service_account_from_a_stale_session() {
    let install = install().await;
    let cookie = stale_administrator(&install).await;

    let refused = install
        .send(
            "POST",
            "/api/service-accounts",
            Some(&cookie),
            Some(json!({ "name": "ci-bot" })),
        )
        .await;

    assert!(is_proof_required(&refused), "{}", refused.body);
}

#[tokio::test]
async fn refuses_to_mint_a_service_accounts_token_from_a_stale_session() {
    let install = install().await;
    let cookie = stale_administrator(&install).await;
    let body = json!({ "name": "deploy", "expiresInDays": 30 });

    let refused = install
        .send(
            "POST",
            "/api/service-accounts/ci-bot/tokens",
            Some(&cookie),
            Some(body),
        )
        .await;

    assert!(is_proof_required(&refused), "{}", refused.body);
}

#[tokio::test]
async fn refuses_to_invite_from_a_stale_session() {
    let install = install().await;
    let cookie = stale_administrator(&install).await;

    let refused = install
        .send(
            "POST",
            "/api/invitations",
            Some(&cookie),
            Some(json!({ "name": "robin" })),
        )
        .await;

    assert!(is_proof_required(&refused), "{}", refused.body);
}

#[tokio::test]
async fn refuses_to_issue_a_reset_link_from_a_stale_session() {
    let install = install().await;
    let cookie = stale_administrator(&install).await;

    let refused = install
        .send(
            "POST",
            "/api/password-resets",
            Some(&cookie),
            Some(json!({ "name": "robin" })),
        )
        .await;

    assert!(is_proof_required(&refused), "{}", refused.body);
}

#[tokio::test]
async fn refuses_to_approve_a_sign_up_from_a_stale_session() {
    let install = install().await;
    let cookie = stale_administrator(&install).await;

    let refused = install
        .send(
            "POST",
            "/api/sign-up-requests/robin/approval",
            Some(&cookie),
            None,
        )
        .await;

    assert!(is_proof_required(&refused), "{}", refused.body);
}

#[tokio::test]
async fn refuses_to_open_sign_up_from_a_stale_session() {
    let install = install().await;
    let cookie = stale_administrator(&install).await;

    let refused = install
        .send(
            "PUT",
            "/api/sign-up",
            Some(&cookie),
            Some(json!({ "isOpen": true })),
        )
        .await;

    assert!(is_proof_required(&refused), "{}", refused.body);
}

#[tokio::test]
async fn refuses_to_close_sign_up_from_a_stale_session() {
    let install = install().await;
    let cookie = stale_administrator(&install).await;

    let refused = install
        .send(
            "PUT",
            "/api/sign-up",
            Some(&cookie),
            Some(json!({ "isOpen": false })),
        )
        .await;

    assert!(is_proof_required(&refused), "{}", refused.body);
}

#[tokio::test]
async fn a_stale_administrator_opens_sign_up_once_they_prove_it_is_them() {
    let install = install().await;
    let cookie = stale_administrator(&install).await;

    let proven = install
        .prove(&cookie, json!({ "password": PASSWORD }))
        .await;
    let opened = install
        .send(
            "PUT",
            "/api/sign-up",
            Some(&cookie),
            Some(json!({ "isOpen": true })),
        )
        .await;

    assert_eq!(proven.status, StatusCode::NO_CONTENT, "{}", proven.body);
    assert_eq!(opened.status, StatusCode::NO_CONTENT, "{}", opened.body);
}

#[tokio::test]
async fn refuses_to_reset_another_principals_factors_from_a_stale_session() {
    let install = install().await;
    let cookie = stale_administrator(&install).await;

    let refused = install
        .send(
            "DELETE",
            "/api/principals/robin/second-factors",
            Some(&cookie),
            None,
        )
        .await;

    assert!(is_proof_required(&refused), "{}", refused.body);
}

#[tokio::test]
async fn refuses_to_change_the_second_factor_policy_from_a_stale_session() {
    let install = install().await;
    let cookie = stale_administrator(&install).await;

    let refused = install
        .send(
            "PUT",
            "/api/second-factor-policy",
            Some(&cookie),
            Some(json!({ "isRequired": false })),
        )
        .await;

    assert!(is_proof_required(&refused), "{}", refused.body);
}

#[tokio::test]
async fn a_refusal_for_want_of_proof_is_audited_with_the_action_refused() {
    let install = install().await;
    let (name, cookie) = install.signed_in().await;
    install.age_proof(&name, "6 minutes").await;

    install.mint(&cookie).await;

    let audited = install.audited("fresh_proof_required", &name).await;
    assert_eq!(audited.len(), 1);
    assert_eq!(audited[0].1, "write");
}

#[tokio::test]
async fn a_proof_is_audited_with_its_kind_and_outcome() {
    let install = install().await;
    let (name, cookie) = install.signed_in().await;
    install.age_proof(&name, "6 minutes").await;

    install
        .prove(&cookie, json!({ "password": "not the password" }))
        .await;
    install
        .prove(&cookie, json!({ "password": PASSWORD }))
        .await;

    assert_eq!(
        install.audited("session_proof_refused", &name).await.len(),
        1
    );
    assert_eq!(
        install
            .audited("session_proven_by_password", &name)
            .await
            .len(),
        1
    );
}

#[tokio::test]
async fn refused_password_proofs_count_against_the_names_sign_in_attempts() {
    let install = install().await;
    let (name, cookie) = install.signed_in().await;
    install.age_proof(&name, "6 minutes").await;
    for _ in 0..5 {
        install
            .prove(&cookie, json!({ "password": "not the password" }))
            .await;
    }

    let throttled = install.sign_in(&name, PASSWORD).await;

    assert_eq!(throttled.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn proving_takes_a_session() {
    let install = install().await;

    let refused = install
        .send("POST", PROOF, None, Some(json!({ "password": PASSWORD })))
        .await;

    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
}
