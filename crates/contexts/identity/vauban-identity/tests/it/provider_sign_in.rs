//! Signing in through an external identity provider: authorisation code with PKCE, the ID
//! token checked in full, and the principal keyed by (issuer, subject).

use crate::provider;

use std::net::SocketAddr;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use provider::{CLIENT_ID, CLIENT_SECRET, FakeProvider, Signing};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tower::ServiceExt;
use vauban_identity::application::{
    DeclaredRepository, IdentityStoreError, LocalAuthorisation, PersonAccess, RepositoryDirectory,
    SecondFactorPolicy, bootstrap_principal, close_ended_provider_sign_ins,
};
use vauban_identity::domain::{Password, SessionLifetime, TotpKeyring};
use vauban_identity::infrastructure::audit::PostgresAudit;
use vauban_identity::infrastructure::http::{
    self, ProviderSignInApi, SecondFactorsApi, SessionApi, TokensApi, TrustedProxies,
};
use vauban_identity::infrastructure::openid_provider::OpenIdProvider;
use vauban_identity::infrastructure::passwords::Argon2Passwords;
use vauban_identity::infrastructure::postgres::{
    PostgresGrants, PostgresPasskeyCeremonies, PostgresPasskeys, PostgresPersonAccess,
    PostgresPrincipals, PostgresProviderPrincipals, PostgresProviderSignIns, PostgresRecoveryCodes,
    PostgresSessions, PostgresSignInThrottle, PostgresTokens, PostgresTotpFactors,
};
use vauban_identity_contract::PrincipalId;

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const AUDIT_WRITER: &str = "postgres://vauban_audit_writer:audit_pw@localhost:5432/vauban";
const MIGRATION: &str = "postgres://vauban_migration:migration_pw@localhost:5432/vauban";
const REDIRECT_URI: &str = "https://vauban.example/api/session/provider/callback";
const PASSWORD: &str = "correct horse battery staple";
const TOTP_KEY: &str = "new=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI";

async fn connect(variable: &str, default: &str) -> PgPool {
    let url = std::env::var(variable).unwrap_or_else(|_| default.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// The install's second-factor policy, fixed for one test.
struct Policy {
    is_required: bool,
}

impl SecondFactorPolicy for Policy {
    async fn is_required(&self) -> Result<bool, IdentityStoreError> {
        Ok(self.is_required)
    }
}

struct Install {
    app: Router,
    pool: PgPool,
    audit: PgPool,
    provider: FakeProvider,
    /// The name the provider offers for its person, unique to the test.
    name: String,
}

struct Configured {
    is_required: bool,
    required_context: Option<&'static str>,
}

const LEFT_TO_EACH: Configured = Configured {
    is_required: false,
    required_context: None,
};

const REQUIRED: Configured = Configured {
    is_required: true,
    required_context: None,
};

fn a_name_of_its_own() -> String {
    format!("alex-{}", uuid::Uuid::now_v7().simple())
}

async fn install() -> Install {
    install_with(LEFT_TO_EACH).await
}

async fn install_with(configured: Configured) -> Install {
    let provider = FakeProvider::start().await;
    install_against(provider, configured).await
}

async fn install_against(provider: FakeProvider, configured: Configured) -> Install {
    let pool = connect("DATABASE_URL", APP).await;
    let audit = connect("VAUBAN_AUDIT_DATABASE_URL", AUDIT_WRITER).await;
    let name = a_name_of_its_own();
    provider.claim("preferred_username", json!(name));
    let identity_provider = OpenIdProvider::new(
        &provider.issuer,
        CLIENT_ID,
        CLIENT_SECRET,
        REDIRECT_URI,
        "preferred_username",
    )
    .expect("settings a provider accepts");
    let sign_in = ProviderSignInApi::new(
        identity_provider,
        PostgresProviderPrincipals::new(pool.clone()),
        PostgresProviderSignIns::new(pool.clone()),
        PostgresSessions::new(pool.clone()),
        Policy {
            is_required: configured.is_required,
        },
        LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
        PostgresAudit::new(audit.clone()),
    )
    .requiring_context(configured.required_context.map(str::to_owned));
    let session = SessionApi::new(
        PostgresPrincipals::new(pool.clone()),
        PostgresSessions::new(pool.clone()),
        Argon2Passwords::new(1),
        PostgresSignInThrottle::new(pool.clone()),
        SessionLifetime::default(),
        TrustedProxies::default(),
    )
    .offering_provider_sign_in();
    let keyring: TotpKeyring = TOTP_KEY.parse().expect("a valid keyring");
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
        Some(
            "https://vauban.example"
                .parse()
                .expect("a valid public URL"),
        ),
    );
    let tokens = TokensApi::new(
        PostgresSessions::new(pool.clone()),
        SessionLifetime::default(),
        PostgresPrincipals::new(pool.clone()),
        PostgresTokens::new(pool.clone()),
        LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
        PostgresAudit::new(audit.clone()),
        NoRepositories,
    );
    Install {
        app: crate::as_assembled(
            http::router(session)
                .merge(http::provider_sign_in_router(sign_in))
                .merge(http::second_factors_router(second_factors))
                .merge(http::tokens_router(tokens)),
        ),
        pool,
        audit,
        provider,
        name,
    }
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

/// A unique local IPv6 /64, which the throttle counts as one client.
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

struct Answer {
    status: StatusCode,
    location: Option<String>,
    cookies: Vec<String>,
    body: Value,
    text: String,
}

impl Answer {
    fn cookie_named(&self, name: &str) -> Option<&str> {
        self.cookies
            .iter()
            .find(|cookie| cookie.starts_with(&format!("{name}=")))
            .map(String::as_str)
    }

    fn session_cookie(&self) -> Option<String> {
        let cookie = self.cookie_named("__Host-vauban_session")?;
        Some(cookie.split(';').next()?.to_owned())
    }
}

async fn send(install: &Install, mut request: Request<Body>) -> Answer {
    request
        .extensions_mut()
        .insert(ConnectInfo(a_client_of_its_own()));
    let response = install.app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let location = response
        .headers()
        .get(header::LOCATION)
        .map(|value| value.to_str().unwrap().to_owned());
    let cookies = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|value| value.to_str().unwrap().to_owned())
        .collect();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Answer {
        status,
        location,
        cookies,
        body,
        text,
    }
}

/// A browser leaving for the provider: where it is sent, and the cookie it keeps.
struct Departure {
    answer: Answer,
    authorisation_url: String,
    cookie: String,
    state: String,
}

fn query_of(url: &str) -> std::collections::HashMap<String, String> {
    serde_urlencoded::from_str(url.split_once('?').map_or("", |(_, query)| query)).unwrap()
}

async fn depart(install: &Install) -> Departure {
    depart_from(install, "/api/session/provider").await
}

async fn depart_from(install: &Install, uri: &str) -> Departure {
    let request = Request::get(uri).body(Body::empty()).unwrap();
    let answer = send(install, request).await;
    let Some(authorisation_url) = answer.location.clone() else {
        panic!("a redirect to the provider, not {}", answer.text);
    };
    let cookie = answer
        .cookie_named("__Host-vauban_provider_sign_in")
        .expect("the sign-in cookie")
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let state = query_of(&authorisation_url)["state"].clone();
    Departure {
        answer,
        authorisation_url,
        cookie,
        state,
    }
}

async fn return_with(install: &Install, cookie: Option<&str>, code: &str, state: &str) -> Answer {
    let query = serde_urlencoded::to_string([("code", code), ("state", state)]).unwrap();
    let mut request = Request::get(format!("/api/session/provider/callback?{query}"));
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    send(install, request.body(Body::empty()).unwrap()).await
}

/// The whole round trip: to the provider, signed in there, and back.
async fn sign_in(install: &Install) -> Answer {
    let departure = depart(install).await;
    let (code, _) = install.provider.grant(&departure.authorisation_url);
    return_with(install, Some(&departure.cookie), &code, &departure.state).await
}

async fn session_of(install: &Install, answer: &Answer) -> Answer {
    let cookie = answer.session_cookie().expect("a session cookie");
    let request = Request::get("/api/session")
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .unwrap();
    send(install, request).await
}

async fn signed_in_principal(install: &Install) -> Value {
    let answer = sign_in(install).await;
    assert_eq!(answer.status, StatusCode::SEE_OTHER, "{}", answer.text);
    session_of(install, &answer).await.body["principal"].clone()
}

/// Refused: back to the login screen, carrying the problem type that names why.
fn assert_refused(answer: &Answer, kind: &str) {
    assert_eq!(answer.status, StatusCode::SEE_OTHER, "{}", answer.text);
    let location = answer.location.as_deref().expect("a redirect");
    assert_eq!(
        location.split_once('?').map(|(path, _)| path),
        Some("/login")
    );
    assert_eq!(
        query_of(location)["problem"],
        format!("urn:vauban:problem:{kind}")
    );
    assert_eq!(answer.session_cookie(), None);
}

async fn audited(install: &Install, principal: uuid::Uuid) -> Vec<String> {
    sqlx::query_scalar("SELECT code FROM audit_record WHERE principal = $1 ORDER BY id")
        .bind(principal)
        .fetch_all(&install.audit)
        .await
        .unwrap()
}

async fn local_principal(install: &Install, name: &str) -> uuid::Uuid {
    let principals = PostgresPrincipals::new(install.pool.clone());
    bootstrap_principal(
        &principals,
        &Argon2Passwords::new(1),
        &name.parse().unwrap(),
        &Password::new(PASSWORD.to_owned()),
    )
    .await
    .unwrap();
    sqlx::query_scalar("SELECT id FROM principal WHERE name = $1")
        .bind(name)
        .fetch_one(&install.pool)
        .await
        .unwrap()
}

async fn is_named(install: &Install, name: &str) -> bool {
    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM principal WHERE name = $1")
        .bind(name)
        .fetch_one(&install.pool)
        .await
        .unwrap()
        == 1
}

// The principal: (issuer, subject), named from the configured claim.

#[tokio::test]
async fn a_first_sign_in_creates_a_principal_named_from_the_claim_and_opens_a_session() {
    let install = install().await;

    let answer = sign_in(&install).await;

    assert_eq!(answer.status, StatusCode::SEE_OTHER, "{}", answer.text);
    assert_eq!(answer.location.as_deref(), Some("/"));
    let session = session_of(&install, &answer).await;
    assert_eq!(session.status, StatusCode::OK);
    assert_eq!(session.body["principal"]["name"], install.name.as_str());
}

#[tokio::test]
async fn a_later_sign_in_finds_the_principal_by_issuer_and_subject_whatever_name_it_offers() {
    let install = install().await;
    let first = signed_in_principal(&install).await;

    install
        .provider
        .claim("preferred_username", json!(a_name_of_its_own()));
    let later = signed_in_principal(&install).await;

    assert_eq!(later["id"], first["id"]);
    assert_eq!(later["name"], install.name.as_str());
}

#[tokio::test]
async fn the_offered_name_is_lowercased() {
    let install = install().await;
    let offered = install.name.to_uppercase();
    install.provider.claim("preferred_username", json!(offered));

    let principal = signed_in_principal(&install).await;

    assert_eq!(principal["name"], install.name.as_str());
}

#[tokio::test]
async fn an_offered_name_outside_the_rule_is_refused_and_creates_nothing() {
    let install = install().await;
    install
        .provider
        .claim("preferred_username", json!("alex@example.com"));

    let answer = sign_in(&install).await;

    assert_refused(&answer, "provider-name-invalid");
    assert!(!is_named(&install, "alex@example.com").await);
}

#[tokio::test]
async fn a_token_offering_no_name_is_refused() {
    let install = install().await;
    install.provider.omit("preferred_username");

    let answer = sign_in(&install).await;

    assert_refused(&answer, "provider-name-invalid");
}

#[tokio::test]
async fn a_name_a_local_principal_holds_is_refused_never_linked() {
    let install = install().await;
    let local = local_principal(&install, &install.name).await;

    let answer = sign_in(&install).await;

    assert_refused(&answer, "provider-name-taken");
    let linked: i64 =
        sqlx::query_scalar("SELECT count(*) FROM provider_identity WHERE principal_id = $1")
            .bind(local)
            .fetch_one(&install.pool)
            .await
            .unwrap();
    assert_eq!(linked, 0);
}

#[tokio::test]
async fn a_refused_name_is_reported_on_the_principal_holding_it() {
    let install = install().await;
    let local = local_principal(&install, &install.name).await;

    sign_in(&install).await;

    assert_eq!(audited(&install, local).await, ["provider_sign_in_refused"]);
}

#[tokio::test]
async fn another_subject_offering_a_name_already_held_is_refused_never_linked() {
    let install = install().await;
    let first = signed_in_principal(&install).await;

    install.provider.claim("sub", json!("another-subject"));
    let answer = sign_in(&install).await;

    assert_refused(&answer, "provider-name-taken");
    assert_eq!(first["name"], install.name.as_str());
}

#[tokio::test]
async fn the_same_subject_from_another_issuer_is_another_identity() {
    let shared_subject = format!("subject-{}", uuid::Uuid::now_v7().simple());
    let first = install().await;
    first.provider.claim("sub", json!(shared_subject));
    let second = install().await;
    second.provider.claim("sub", json!(shared_subject));

    let one = signed_in_principal(&first).await;
    let other = signed_in_principal(&second).await;

    assert_ne!(one["id"], other["id"]);
}

#[tokio::test]
async fn a_first_sign_in_is_audited_as_a_principal_created_through_the_provider() {
    let install = install().await;

    let principal = signed_in_principal(&install).await;

    let id = principal["id"].as_str().unwrap().parse().unwrap();
    assert_eq!(audited(&install, id).await, ["provider_principal_created"]);
}

#[tokio::test]
async fn what_a_first_sign_in_receives_as_declared_is_audited() {
    let install = install().await;
    crate::newcomers::declares_a_grant_to(&install.pool, &install.name).await;

    let principal = signed_in_principal(&install).await;

    let id = principal["id"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        audited(&install, id).await,
        ["provider_principal_created", "declared_grants_received"]
    );
}

#[tokio::test]
async fn a_name_a_local_principal_holds_is_refused_even_with_a_matching_verified_email() {
    let install = install().await;
    local_principal(&install, &install.name).await;
    let email = format!("{}@example.com", install.name);
    install.provider.claim("email", json!(email));
    install.provider.claim("email_verified", json!(true));

    let answer = sign_in(&install).await;

    assert_refused(&answer, "provider-name-taken");
}

#[tokio::test]
async fn a_provider_principal_no_longer_active_is_refused() {
    let install = install().await;
    let principal = signed_in_principal(&install).await;
    let id: uuid::Uuid = principal["id"].as_str().unwrap().parse().unwrap();
    sqlx::query("UPDATE principal SET state = 'pre_activated' WHERE id = $1")
        .bind(id)
        .execute(&install.pool)
        .await
        .unwrap();

    let answer = sign_in(&install).await;

    assert_refused(&answer, "provider-principal-inactive");
}

#[tokio::test]
async fn a_provider_principal_whose_access_ended_is_refused() {
    let install = install().await;
    let principal = signed_in_principal(&install).await;
    let administrator = local_principal(&install, &a_name_of_its_own()).await;
    PostgresPersonAccess::new(install.pool.clone())
        .end(
            &principal["name"].as_str().unwrap().parse().unwrap(),
            PrincipalId::from_uuid(administrator),
        )
        .await
        .unwrap();

    let answer = sign_in(&install).await;

    assert_refused(&answer, "provider-principal-inactive");
}

#[tokio::test]
async fn a_provider_principal_cannot_sign_in_with_a_password() {
    let install = install().await;
    signed_in_principal(&install).await;

    let request = Request::post("/api/session")
        .header(header::CONTENT_TYPE, "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(Body::from(
            json!({ "name": install.name, "password": PASSWORD }).to_string(),
        ))
        .unwrap();
    let answer = send(&install, request).await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

// The authorisation request: code with PKCE S256, a single-use state and nonce.

#[tokio::test]
async fn the_browser_is_sent_to_the_provider_for_a_code_with_pkce_s256() {
    let install = install().await;

    let departure = depart(&install).await;

    assert_eq!(departure.answer.status, StatusCode::SEE_OTHER);
    let url = &departure.authorisation_url;
    assert!(url.starts_with(&format!("{}/authorize?", install.provider.issuer)));
    let query = query_of(url);
    assert_eq!(query["response_type"], "code");
    assert_eq!(query["client_id"], CLIENT_ID);
    assert_eq!(query["redirect_uri"], REDIRECT_URI);
    assert_eq!(query["code_challenge_method"], "S256");
    assert!(query["scope"].split(' ').any(|scope| scope == "openid"));
    assert!(!query["nonce"].is_empty());
}

#[tokio::test]
async fn two_departures_never_share_a_state_or_a_nonce() {
    let install = install().await;

    let (one, other) = (depart(&install).await, depart(&install).await);

    let (one, other) = (
        query_of(&one.authorisation_url),
        query_of(&other.authorisation_url),
    );
    assert_ne!(one["state"], other["state"]);
    assert_ne!(one["nonce"], other["nonce"]);
}

#[tokio::test]
async fn the_sign_in_cookie_is_host_only_secure_http_only_lax_and_lives_five_minutes() {
    let install = install().await;

    let departure = depart(&install).await;

    let cookie = departure
        .answer
        .cookie_named("__Host-vauban_provider_sign_in")
        .unwrap()
        .to_owned();
    for attribute in [
        "Path=/",
        "Secure",
        "HttpOnly",
        "SameSite=Lax",
        "Max-Age=300",
    ] {
        assert!(cookie.contains(attribute), "{cookie}");
    }
    assert!(!cookie.contains("Domain"), "{cookie}");
}

#[tokio::test]
async fn the_code_is_exchanged_with_its_verifier_and_the_exact_redirect_uri() {
    let install = install().await;
    let departure = depart(&install).await;
    let (code, granted) = install.provider.grant(&departure.authorisation_url);

    return_with(&install, Some(&departure.cookie), &code, &departure.state).await;

    let exchange = install.provider.exchanges().pop().expect("an exchange");
    assert_eq!(exchange.redirect_uri, REDIRECT_URI);
    let verifier = exchange.code_verifier.expect("a PKCE verifier");
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    assert_eq!(challenge, granted.code_challenge);
    assert_eq!(granted.code_challenge_method, "S256");
}

#[tokio::test]
async fn a_return_without_the_sign_in_cookie_is_refused() {
    let install = install().await;
    let departure = depart(&install).await;
    let (code, _) = install.provider.grant(&departure.authorisation_url);

    let answer = return_with(&install, None, &code, &departure.state).await;

    assert_refused(&answer, "provider-sign-in-unknown");
    assert!(install.provider.exchanges().is_empty());
}

#[tokio::test]
async fn a_return_whose_state_is_not_the_cookies_is_refused() {
    let install = install().await;
    let mine = depart(&install).await;
    let theirs = depart(&install).await;
    let (code, _) = install.provider.grant(&theirs.authorisation_url);

    let answer = return_with(&install, Some(&mine.cookie), &code, &theirs.state).await;

    assert_refused(&answer, "provider-sign-in-unknown");
    assert!(install.provider.exchanges().is_empty());
}

#[tokio::test]
async fn a_state_is_used_once() {
    let install = install().await;
    let departure = depart(&install).await;
    let (code, _) = install.provider.grant(&departure.authorisation_url);
    return_with(&install, Some(&departure.cookie), &code, &departure.state).await;
    let (again, _) = install.provider.grant(&departure.authorisation_url);

    let answer = return_with(&install, Some(&departure.cookie), &again, &departure.state).await;

    assert_refused(&answer, "provider-sign-in-unknown");
}

async fn age_sign_in(install: &Install, departure: &Departure) {
    sqlx::query(
        "WITH taken AS (DELETE FROM provider_sign_in WHERE state_hash = $1 RETURNING *)
         INSERT INTO provider_sign_in (state_hash, nonce, pkce_verifier, created_at)
         SELECT state_hash, nonce, pkce_verifier, now() - interval '301 seconds' FROM taken",
    )
    .bind(state_hash(departure))
    .execute(&install.pool)
    .await
    .unwrap();
}

fn state_hash(departure: &Departure) -> Vec<u8> {
    Sha256::digest(departure.state.as_bytes()).to_vec()
}

async fn is_kept(install: &Install, departure: &Departure) -> bool {
    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM provider_sign_in WHERE state_hash = $1")
        .bind(state_hash(departure))
        .fetch_one(&install.pool)
        .await
        .unwrap()
        == 1
}

#[tokio::test]
async fn a_state_older_than_five_minutes_is_refused() {
    let install = install().await;
    let departure = depart(&install).await;
    let (code, _) = install.provider.grant(&departure.authorisation_url);
    age_sign_in(&install, &departure).await;

    let answer = return_with(&install, Some(&departure.cookie), &code, &departure.state).await;

    assert_refused(&answer, "provider-sign-in-unknown");
}

#[tokio::test]
async fn the_return_clears_the_sign_in_cookie() {
    let install = install().await;

    let answer = sign_in(&install).await;

    let cleared = answer
        .cookie_named("__Host-vauban_provider_sign_in")
        .expect("the sign-in cookie, cleared");
    assert!(cleared.contains("Max-Age=0"), "{cleared}");
}

#[tokio::test]
async fn a_refused_return_clears_the_sign_in_cookie_too() {
    let install = install_with(REQUIRED).await;

    let answer = sign_in(&install).await;

    assert_refused(&answer, "provider-second-factor-missing");
    let cleared = answer
        .cookie_named("__Host-vauban_provider_sign_in")
        .expect("the sign-in cookie, cleared");
    assert!(cleared.contains("Max-Age=0"), "{cleared}");
}

#[tokio::test]
async fn the_return_leads_to_the_application_whatever_its_query_names() {
    let install = install().await;
    let departure = depart(&install).await;
    let (code, _) = install.provider.grant(&departure.authorisation_url);
    let query = serde_urlencoded::to_string([
        ("code", code.as_str()),
        ("state", departure.state.as_str()),
        ("next", "https://elsewhere.example/"),
        ("redirect_uri", "https://elsewhere.example/"),
    ])
    .unwrap();
    let request = Request::get(format!("/api/session/provider/callback?{query}"))
        .header(header::COOKIE, &departure.cookie)
        .body(Body::empty())
        .unwrap();

    let answer = send(&install, request).await;

    assert_eq!(answer.status, StatusCode::SEE_OTHER, "{}", answer.text);
    assert_eq!(answer.location.as_deref(), Some("/"));
}

#[tokio::test]
async fn an_unreachable_provider_is_answered_as_unavailable() {
    let install = install_against(FakeProvider::unreachable(), LEFT_TO_EACH).await;

    let request = Request::get("/api/session/provider")
        .body(Body::empty())
        .unwrap();
    let answer = send(&install, request).await;

    assert_refused(&answer, "provider-unavailable");
}

// The ID token, checked in full.

#[tokio::test]
async fn a_token_signed_with_es256_is_accepted() {
    let install = install().await;
    install.provider.sign_with(Signing::Es256);

    let answer = sign_in(&install).await;

    assert_eq!(answer.status, StatusCode::SEE_OTHER, "{}", answer.text);
}

#[tokio::test]
async fn an_unsigned_token_is_refused() {
    let install = install().await;
    install.provider.advertise_algorithms(vec!["none", "RS256"]);
    install.provider.sign_with(Signing::Unsigned);

    let answer = sign_in(&install).await;

    assert_refused(&answer, "provider-token-refused");
}

#[tokio::test]
async fn a_token_signed_with_the_client_secret_is_refused_though_the_provider_advertises_it() {
    let install = install().await;
    install
        .provider
        .advertise_algorithms(vec!["HS256", "RS256"]);
    install.provider.sign_with(Signing::Hs256);

    let answer = sign_in(&install).await;

    assert_refused(&answer, "provider-token-refused");
}

#[tokio::test]
async fn a_token_signed_with_a_key_the_provider_never_published_is_refused() {
    let install = install().await;
    install.provider.sign_with(Signing::UnpublishedKey);

    let answer = sign_in(&install).await;

    assert_refused(&answer, "provider-token-refused");
}

#[tokio::test]
async fn a_token_from_another_issuer_is_refused() {
    let install = install().await;
    install
        .provider
        .claim("iss", json!(format!("{}/other", install.provider.issuer)));

    let answer = sign_in(&install).await;

    assert_refused(&answer, "provider-token-refused");
}

#[tokio::test]
async fn a_token_for_another_client_is_refused() {
    let install = install().await;
    install.provider.claim("aud", json!("another-client"));

    let answer = sign_in(&install).await;

    assert_refused(&answer, "provider-token-refused");
}

#[tokio::test]
async fn a_token_for_several_audiences_is_accepted_when_vauban_is_its_authorised_party() {
    let install = install().await;
    install
        .provider
        .claim("aud", json!([CLIENT_ID, "another-client"]));
    install.provider.claim("azp", json!(CLIENT_ID));

    let answer = sign_in(&install).await;

    assert_eq!(answer.status, StatusCode::SEE_OTHER, "{}", answer.text);
}

#[tokio::test]
async fn a_token_for_several_audiences_naming_no_authorised_party_is_refused() {
    let install = install().await;
    install
        .provider
        .claim("aud", json!([CLIENT_ID, "another-client"]));

    let answer = sign_in(&install).await;

    assert_refused(&answer, "provider-token-refused");
}

#[tokio::test]
async fn a_token_authorised_for_another_party_is_refused() {
    let install = install().await;
    install
        .provider
        .claim("aud", json!([CLIENT_ID, "another-client"]));
    install.provider.claim("azp", json!("another-client"));

    let answer = sign_in(&install).await;

    assert_refused(&answer, "provider-token-refused");
}

fn seconds_from_now(offset: i64) -> Value {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    json!(i64::try_from(now).unwrap() + offset)
}

#[tokio::test]
async fn a_token_expired_more_than_a_minute_ago_is_refused() {
    let install = install().await;
    install.provider.claim("exp", seconds_from_now(-61));

    let answer = sign_in(&install).await;

    assert_refused(&answer, "provider-token-refused");
}

#[tokio::test]
async fn a_token_expired_within_a_minute_is_accepted() {
    let install = install().await;
    install.provider.claim("exp", seconds_from_now(-30));

    let answer = sign_in(&install).await;

    assert_eq!(answer.status, StatusCode::SEE_OTHER, "{}", answer.text);
}

#[tokio::test]
async fn a_token_issued_more_than_a_minute_ahead_is_refused() {
    let install = install().await;
    install.provider.claim("iat", seconds_from_now(120));

    let answer = sign_in(&install).await;

    assert_refused(&answer, "provider-token-refused");
}

#[tokio::test]
async fn a_token_issued_more_than_a_minute_ago_is_refused() {
    let install = install().await;
    install.provider.claim("iat", seconds_from_now(-120));

    let answer = sign_in(&install).await;

    assert_refused(&answer, "provider-token-refused");
}

#[tokio::test]
async fn a_token_carrying_another_nonce_is_refused() {
    let install = install().await;
    install.provider.claim("nonce", json!("another-nonce"));

    let answer = sign_in(&install).await;

    assert_refused(&answer, "provider-token-refused");
}

#[tokio::test]
async fn a_token_carrying_no_nonce_is_refused() {
    let install = install().await;
    install.provider.omit("nonce");

    let answer = sign_in(&install).await;

    assert_refused(&answer, "provider-token-refused");
}

// The provider's keys: kept, fetched again once for a key not yet known, and only from its
// published key set.

#[tokio::test]
async fn the_providers_keys_are_fetched_once_for_many_sign_ins() {
    let install = install().await;

    signed_in_principal(&install).await;
    signed_in_principal(&install).await;

    assert_eq!(install.provider.key_fetches(), 1);
}

#[tokio::test]
async fn a_key_the_provider_rotated_in_is_fetched_once_and_accepted() {
    let install = install().await;
    signed_in_principal(&install).await;
    install.provider.rotate_key();

    let answer = sign_in(&install).await;

    assert_eq!(answer.status, StatusCode::SEE_OTHER, "{}", answer.text);
    assert_eq!(install.provider.key_fetches(), 2);
}

#[tokio::test]
async fn a_token_naming_its_key_by_url_is_refused_after_one_fetch_of_the_published_keys() {
    let install = install().await;
    install.provider.sign_with(Signing::KeyNamedByJku);

    let answer = sign_in(&install).await;

    assert_refused(&answer, "provider-token-refused");
    assert_eq!(install.provider.key_fetches(), 2);
}

// No provider token reaches the browser, and none is kept.

#[tokio::test]
async fn no_provider_token_reaches_the_browser() {
    let install = install().await;

    let answer = sign_in(&install).await;
    let session = session_of(&install, &answer).await;

    let tokens = install.provider.tokens();
    assert_eq!(tokens.len(), 2);
    for token in tokens {
        for seen in [&answer.text, &session.text] {
            assert!(!seen.contains(&token));
        }
        assert!(answer.cookies.iter().all(|cookie| !cookie.contains(&token)));
        assert!(!answer.location.clone().unwrap_or_default().contains(&token));
    }
}

#[tokio::test]
async fn nothing_of_the_sign_in_is_kept_past_the_return() {
    let install = install().await;
    let departure = depart(&install).await;
    let (code, _) = install.provider.grant(&departure.authorisation_url);

    return_with(&install, Some(&departure.cookie), &code, &departure.state).await;

    assert!(!is_kept(&install, &departure).await);
}

#[tokio::test]
async fn maintenance_closes_the_sign_ins_past_five_minutes() {
    let install = install().await;
    let departure = depart(&install).await;
    age_sign_in(&install, &departure).await;

    close_ended_provider_sign_ins(&PostgresProviderSignIns::new(install.pool.clone()))
        .await
        .unwrap();

    assert!(!is_kept(&install, &departure).await);
}

#[tokio::test]
async fn maintenance_leaves_the_sign_ins_still_awaited() {
    let install = install().await;
    let departure = depart(&install).await;

    close_ended_provider_sign_ins(&PostgresProviderSignIns::new(install.pool.clone()))
        .await
        .unwrap();

    assert!(is_kept(&install, &departure).await);
}

// The second factor, asserted by the provider.

#[tokio::test]
async fn with_the_policy_required_a_token_asserting_no_second_factor_is_refused_naming_why() {
    let install = install_with(REQUIRED).await;

    let answer = sign_in(&install).await;

    assert_refused(&answer, "provider-second-factor-missing");
    assert!(!is_named(&install, &install.name).await);
}

#[tokio::test]
async fn with_the_policy_required_an_existing_principal_asserting_no_second_factor_is_refused() {
    let install = install().await;
    let principal = signed_in_principal(&install).await;
    let required = install_against(install.provider.clone(), REQUIRED).await;
    required
        .provider
        .claim("preferred_username", json!(install.name));

    let answer = sign_in(&required).await;

    assert_refused(&answer, "provider-second-factor-missing");
    let id = principal["id"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        audited(&install, id).await,
        ["provider_principal_created", "provider_sign_in_refused"]
    );
}

#[tokio::test]
async fn with_the_policy_required_each_second_factor_method_is_accepted() {
    for method in ["mfa", "otp", "hwk"] {
        let install = install_with(REQUIRED).await;
        install.provider.claim("amr", json!(["pwd", method]));

        let answer = sign_in(&install).await;

        assert_eq!(
            answer.status,
            StatusCode::SEE_OTHER,
            "{method}: {}",
            answer.text
        );
    }
}

#[tokio::test]
async fn with_the_policy_required_the_configured_context_is_accepted() {
    let install = install_with(Configured {
        is_required: true,
        required_context: Some("gold"),
    })
    .await;
    install.provider.claim("acr", json!("gold"));

    let answer = sign_in(&install).await;

    assert_eq!(answer.status, StatusCode::SEE_OTHER, "{}", answer.text);
}

#[tokio::test]
async fn with_the_policy_required_another_context_is_refused() {
    let install = install_with(Configured {
        is_required: true,
        required_context: Some("gold"),
    })
    .await;
    install.provider.claim("acr", json!("silver"));

    let answer = sign_in(&install).await;

    assert_refused(&answer, "provider-second-factor-missing");
}

#[tokio::test]
async fn with_the_policy_left_to_each_no_second_factor_is_checked() {
    let install = install_with(LEFT_TO_EACH).await;
    install.provider.omit("amr");

    let answer = sign_in(&install).await;

    assert_eq!(answer.status, StatusCode::SEE_OTHER, "{}", answer.text);
}

#[tokio::test]
async fn a_provider_principal_meets_no_local_second_step() {
    let install = install_with(REQUIRED).await;
    install.provider.claim("amr", json!(["mfa"]));

    let answer = sign_in(&install).await;
    let session = session_of(&install, &answer).await;

    assert_eq!(session.status, StatusCode::OK, "{}", session.text);
    assert_eq!(session.body["principal"]["name"], install.name.as_str());
}

// The signed-out visitor is offered the provider only when one is configured.

#[tokio::test]
async fn a_signed_out_visitor_is_offered_the_provider() {
    let install = install().await;

    let request = Request::get("/api/session").body(Body::empty()).unwrap();
    let answer = send(&install, request).await;

    assert_eq!(
        answer.body["affordances"]["signInWithProvider"],
        json!({ "method": "GET", "href": "/api/session/provider" })
    );
}

#[tokio::test]
async fn without_a_provider_a_signed_out_visitor_is_offered_none() {
    let pool = connect("DATABASE_URL", APP).await;
    let app = crate::as_assembled(http::router(SessionApi::new(
        PostgresPrincipals::new(pool.clone()),
        PostgresSessions::new(pool.clone()),
        Argon2Passwords::new(1),
        PostgresSignInThrottle::new(pool),
        SessionLifetime::default(),
        TrustedProxies::default(),
    )));

    let request = Request::get("/api/session").body(Body::empty()).unwrap();
    let response = app.oneshot(request).await.unwrap();
    let body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap()).unwrap();

    assert_eq!(body["affordances"].get("signInWithProvider"), None);
}

/// A request to the caller's own second factors, from the same origin, under the given session.
async fn own_second_factors(install: &Install, method: &str, uri: &str, cookie: &str) -> Answer {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, cookie)
        .body(Body::from(json!({ "code": "123456" }).to_string()))
        .unwrap();
    send(install, request).await
}

async fn provider_session(install: &Install) -> String {
    sign_in(install)
        .await
        .session_cookie()
        .expect("a session cookie")
}

fn assert_second_factors_at_provider(answer: &Answer) {
    assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.text);
    assert_eq!(
        answer.body["type"],
        "urn:vauban:problem:second-factors-at-provider"
    );
}

#[tokio::test]
async fn a_provider_principal_is_offered_no_second_factor_of_its_own() {
    let install = install().await;
    let cookie = provider_session(&install).await;

    let answer = own_second_factors(&install, "GET", "/api/second-factors", &cookie).await;

    assert_second_factors_at_provider(&answer);
}

#[tokio::test]
async fn a_provider_principal_cannot_enrol_a_one_time_code() {
    let install = install().await;
    let cookie = provider_session(&install).await;

    let answer = own_second_factors(&install, "POST", "/api/second-factors/totp", &cookie).await;

    assert_second_factors_at_provider(&answer);
}

#[tokio::test]
async fn a_provider_principal_cannot_confirm_a_one_time_code() {
    let install = install().await;
    let cookie = provider_session(&install).await;
    let uri = format!(
        "/api/second-factors/totp/{}/confirmation",
        uuid::Uuid::now_v7()
    );

    let answer = own_second_factors(&install, "POST", &uri, &cookie).await;

    assert_second_factors_at_provider(&answer);
}

#[tokio::test]
async fn a_provider_principal_cannot_enrol_a_passkey() {
    let install = install().await;
    let cookie = provider_session(&install).await;

    let answer =
        own_second_factors(&install, "POST", "/api/second-factors/passkeys", &cookie).await;

    assert_second_factors_at_provider(&answer);
}

#[tokio::test]
async fn a_provider_principal_cannot_issue_recovery_codes() {
    let install = install().await;
    let cookie = provider_session(&install).await;

    let answer = own_second_factors(
        &install,
        "POST",
        "/api/second-factors/recovery-codes",
        &cookie,
    )
    .await;

    assert_second_factors_at_provider(&answer);
}

// A provider principal proves its session afresh at the provider.

async fn mint_token(install: &Install, cookie: &str) -> Answer {
    let request = Request::post("/api/tokens")
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, cookie)
        .body(Body::from(
            json!({ "name": a_name_of_its_own(), "expiresInDays": 30 }).to_string(),
        ))
        .unwrap();
    send(install, request).await
}

async fn age_proof(install: &Install, minutes: u32) {
    let migration = connect("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION).await;
    sqlx::query(
        "UPDATE vauban.session SET second_step_at = now() - make_interval(mins => $2)
         WHERE principal_id = (SELECT id FROM vauban.principal WHERE name = $1)",
    )
    .bind(&install.name)
    .bind(i32::try_from(minutes).unwrap())
    .execute(&migration)
    .await
    .unwrap();
}

#[tokio::test]
async fn a_departure_to_prove_the_session_asks_the_provider_to_sign_the_person_in_again() {
    let install = install().await;

    let departure = depart_from(&install, "/api/session/provider?prompt=login").await;

    assert_eq!(query_of(&departure.authorisation_url)["prompt"], "login");
}

#[tokio::test]
async fn a_plain_departure_lets_the_provider_remember_the_person() {
    let install = install().await;

    let departure = depart(&install).await;

    assert!(!query_of(&departure.authorisation_url).contains_key("prompt"));
}

#[tokio::test]
async fn a_provider_sign_in_starts_the_session_fresh() {
    let install = install().await;
    let cookie = provider_session(&install).await;

    let minted = mint_token(&install, &cookie).await;

    assert_eq!(minted.status, StatusCode::CREATED, "{}", minted.text);
}

#[tokio::test]
async fn a_stale_provider_session_is_offered_a_new_sign_in_at_the_provider_alone() {
    let install = install().await;
    let cookie = provider_session(&install).await;
    age_proof(&install, 6).await;

    let refused = mint_token(&install, &cookie).await;

    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.text);
    assert_eq!(
        refused.body["affordances"],
        json!({ "proveWithProvider": {
            "method": "GET",
            "href": "/api/session/provider?prompt=login"
        } })
    );
}
