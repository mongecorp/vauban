//! `/v2/token`: a Vauban token, sent as the Basic password, exchanged for a short bearer token
//! that names its principal and the token it came from.

use std::net::SocketAddr;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;
use vauban_identity::application::{Tokens, bootstrap_principal, revoke_token};
use vauban_identity::domain::{Password, TokenKind, TokenScope, TokenSecret, TokenTerms};
use vauban_identity::infrastructure::http::{self, RegistryTokenApi, TrustedProxies};
use vauban_identity::infrastructure::passwords::Argon2Passwords;
use vauban_identity::infrastructure::postgres::{
    PostgresPrincipals, PostgresSignInThrottle, PostgresTokens,
};
use vauban_identity::infrastructure::registry_token::{
    SecretBearerIdentity, SigningKeys, TokenIdentity,
};
use vauban_identity_contract::{Action, Identity, PrincipalId, Resource};

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const KEYS: &str = "2026-12=c2lnbmluZy1rZXktb25lLXRoYXQtaXMtbG9uZy1lbm91Z2g";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

fn keys(text: &str) -> SigningKeys {
    text.parse().expect("a valid keyring")
}

struct Install {
    app: Router,
    pool: PgPool,
}

async fn install() -> Install {
    let pool = pool().await;
    let api = RegistryTokenApi::new(
        PostgresTokens::new(pool.clone()),
        PostgresSignInThrottle::new(pool.clone()),
        keys(KEYS),
        TrustedProxies::default(),
    );
    Install {
        app: http::registry_token_router(api),
        pool,
    }
}

fn identity(install: &Install, signing: &str) -> TokenIdentity<PostgresTokens> {
    TokenIdentity::new(
        PostgresTokens::new(install.pool.clone()),
        keys(signing),
        Duration::ZERO,
    )
}

/// The identity npm resolves through: a Vauban token's secret as the bearer, or a bearer token.
fn secret_identity(
    install: &Install,
) -> SecretBearerIdentity<TokenIdentity<PostgresTokens>, PostgresTokens> {
    SecretBearerIdentity::new(
        identity(install, KEYS),
        PostgresTokens::new(install.pool.clone()),
        Duration::ZERO,
    )
}

/// A unique local IPv6 /64, which the throttle counts as one client.
fn a_client_of_its_own() -> SocketAddr {
    let [.., a, b, c, d] = uuid::Uuid::now_v7().as_u128().to_be_bytes();
    let network = std::net::Ipv6Addr::new(
        0xfd00,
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

/// A principal of its own, holding one token scoped as given; answers name, principal, secret
/// and token id.
async fn holder(install: &Install, scope: TokenScope) -> (String, PrincipalId, String, uuid::Uuid) {
    let name = format!("ci-{}", uuid::Uuid::now_v7().simple());
    let principals = PostgresPrincipals::new(install.pool.clone());
    bootstrap_principal(
        &principals,
        &Argon2Passwords::new(1),
        &name.parse().unwrap(),
        &Password::new("a long enough password".to_owned()),
    )
    .await
    .unwrap();
    let principal = {
        use vauban_identity::application::Principals;
        principals
            .credential(&name.parse().unwrap())
            .await
            .unwrap()
            .unwrap()
            .principal
    };
    let terms = TokenTerms::new(
        principal,
        "pipeline".parse().unwrap(),
        TokenKind::Personal,
        scope,
        Duration::from_secs(30 * 24 * 60 * 60),
    )
    .unwrap();
    let secret = TokenSecret::generate();
    let token = PostgresTokens::new(install.pool.clone())
        .mint(&terms, &secret.hash())
        .await
        .unwrap()
        .unwrap();
    (name, principal, secret.to_text(), token.id)
}

struct Answer {
    status: StatusCode,
    cache_control: Option<String>,
    body: Value,
    text: String,
}

async fn exchange(install: &Install, basic: Option<(&str, &str)>, client: SocketAddr) -> Answer {
    let mut request = Request::get("/v2/token?service=vauban&scope=repository:team/app:pull");
    if let Some((user, password)) = basic {
        let credential = STANDARD.encode(format!("{user}:{password}"));
        request = request.header(header::AUTHORIZATION, format!("Basic {credential}"));
    }
    let mut request = request.body(Body::empty()).unwrap();
    request.extensions_mut().insert(ConnectInfo(client));
    let response = install.app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let cache_control = response
        .headers()
        .get(header::CACHE_CONTROL)
        .map(|value| value.to_str().unwrap().to_owned());
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    Answer {
        status,
        cache_control,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        text: String::from_utf8_lossy(&bytes).into_owned(),
    }
}

#[tokio::test]
async fn exchanges_a_token_for_a_short_bearer_token_that_names_its_principal() {
    let install = install().await;
    let (name, principal, secret, _) = holder(&install, TokenScope::Everything).await;

    let answer = exchange(&install, Some((&name, &secret)), a_client_of_its_own()).await;

    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.body["expires_in"], 300);
    let bearer = answer.body["token"].as_str().unwrap();
    assert_eq!(answer.body["access_token"], bearer);
    let caller = identity(&install, KEYS)
        .resolve(bearer)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(caller.principal(), principal);
}

#[tokio::test]
async fn a_bearer_token_is_answered_never_to_be_stored() {
    let install = install().await;
    let (name, _, secret, _) = holder(&install, TokenScope::Everything).await;

    let answer = exchange(&install, Some((&name, &secret)), a_client_of_its_own()).await;

    assert_eq!(answer.cache_control.as_deref(), Some("no-store"));
}

#[tokio::test]
async fn a_bearer_token_names_the_token_it_was_exchanged_for() {
    let install = install().await;
    let (name, _, secret, token) = holder(&install, TokenScope::Everything).await;
    let answer = exchange(&install, Some((&name, &secret)), a_client_of_its_own()).await;

    let caller = identity(&install, KEYS)
        .resolve(answer.body["token"].as_str().unwrap())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(caller.token(), Some(token));
}

#[tokio::test]
async fn refuses_a_wrong_secret_and_a_name_that_is_not_the_owner_s_alike() {
    let someone_else = format!("someone-else-{}", uuid::Uuid::now_v7().simple());
    let install = install().await;
    let (name, _, secret, _) = holder(&install, TokenScope::Everything).await;

    let wrong_secret = exchange(
        &install,
        Some((&name, "not-the-secret")),
        a_client_of_its_own(),
    )
    .await;
    let wrong_name = exchange(
        &install,
        Some((&someone_else, &secret)),
        a_client_of_its_own(),
    )
    .await;

    assert_eq!(wrong_secret.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        (wrong_name.status, wrong_name.text),
        (wrong_secret.status, wrong_secret.text)
    );
}

#[tokio::test]
async fn a_refused_exchange_never_repeats_the_credentials() {
    let install = install().await;
    let (name, _, _, _) = holder(&install, TokenScope::Everything).await;

    let answer = exchange(
        &install,
        Some((&name, "hunter2-secret")),
        a_client_of_its_own(),
    )
    .await;

    assert!(!answer.text.contains("hunter2-secret"), "{}", answer.text);
}

#[tokio::test]
async fn a_revoked_token_is_exchanged_for_nothing() {
    let install = install().await;
    let (name, principal, secret, id) = holder(&install, TokenScope::Everything).await;
    revoke_token(&PostgresTokens::new(install.pool.clone()), principal, id)
        .await
        .unwrap();

    let answer = exchange(&install, Some((&name, &secret)), a_client_of_its_own()).await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_bearer_token_names_nobody_once_its_token_is_revoked() {
    let install = install().await;
    let (name, principal, secret, id) = holder(&install, TokenScope::Everything).await;
    let answer = exchange(&install, Some((&name, &secret)), a_client_of_its_own()).await;
    let bearer = answer.body["token"].as_str().unwrap().to_owned();

    revoke_token(&PostgresTokens::new(install.pool.clone()), principal, id)
        .await
        .unwrap();

    assert_eq!(
        identity(&install, KEYS).resolve(&bearer).await.unwrap(),
        None
    );
}

#[tokio::test]
async fn without_credentials_the_exchange_answers_an_anonymous_bearer_token() {
    let install = install().await;

    let answer = exchange(&install, None, a_client_of_its_own()).await;

    assert_eq!(answer.status, StatusCode::OK);
    let bearer = answer.body["token"].as_str().unwrap();
    let caller = identity(&install, KEYS)
        .resolve(bearer)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(caller.principal(), PrincipalId::ANONYMOUS);
}

#[tokio::test]
async fn a_scoped_token_s_bearer_reaches_no_further_than_its_scope() {
    let install = install().await;
    let team = Resource::repository(uuid::Uuid::now_v7());
    let (name, _, secret, _) = holder(&install, TokenScope::Only(vec![(team, Action::Read)])).await;
    let answer = exchange(&install, Some((&name, &secret)), a_client_of_its_own()).await;

    let caller = identity(&install, KEYS)
        .resolve(answer.body["token"].as_str().unwrap())
        .await
        .unwrap()
        .unwrap();

    assert!(caller.reaches(Action::Read, team));
    assert!(!caller.reaches(Action::Write, team));
}

#[tokio::test]
async fn after_five_wrong_secrets_a_wrong_secret_waits() {
    let install = install().await;
    let (name, _, _, _) = holder(&install, TokenScope::Everything).await;
    for _ in 0..5 {
        exchange(&install, Some((&name, "wrong")), a_client_of_its_own()).await;
    }

    let answer = exchange(&install, Some((&name, "wrong")), a_client_of_its_own()).await;

    assert_eq!(answer.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn refusals_spread_across_many_names_from_one_client_end_in_a_wait() {
    let install = install().await;
    let client = a_client_of_its_own();
    let spray = uuid::Uuid::now_v7().simple().to_string();
    for guess in 0..50 {
        let name = format!("sprayed-{guess}-{spray}");
        exchange(&install, Some((&name, "wrong")), client).await;
    }

    let answer = exchange(
        &install,
        Some((&format!("sprayed-last-{spray}"), "wrong")),
        client,
    )
    .await;

    assert_eq!(answer.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn a_valid_token_is_exchanged_once_its_name_s_refusals_are_used_up() {
    let install = install().await;
    let (name, _, secret, _) = holder(&install, TokenScope::Everything).await;
    for _ in 0..5 {
        exchange(&install, Some((&name, "wrong")), a_client_of_its_own()).await;
    }

    let answer = exchange(&install, Some((&name, &secret)), a_client_of_its_own()).await;

    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
}

#[tokio::test]
async fn twenty_concurrent_exchanges_of_one_valid_token_all_succeed() {
    let install = install().await;
    let (name, _, secret, _) = holder(&install, TokenScope::Everything).await;
    let client = a_client_of_its_own();

    let exchanges = (0..20).map(|_| exchange(&install, Some((&name, &secret)), client));
    let answers = futures_util::future::join_all(exchanges).await;

    let refused: Vec<_> = answers
        .iter()
        .filter(|answer| answer.status != StatusCode::OK)
        .map(|answer| answer.status)
        .collect();
    assert_eq!(refused, Vec::<StatusCode>::new());
}

#[tokio::test]
async fn a_bearer_token_signed_by_a_key_the_install_does_not_hold_names_nobody() {
    let install = install().await;
    let (name, _, secret, _) = holder(&install, TokenScope::Everything).await;
    let answer = exchange(&install, Some((&name, &secret)), a_client_of_its_own()).await;
    let bearer = answer.body["token"].as_str().unwrap();

    let elsewhere = identity(
        &install,
        "other=YW5vdGhlci1pbnN0YWxsLWVudGlyZWx5LWl0cy1vd24ta2V5",
    );

    assert_eq!(elsewhere.resolve(bearer).await.unwrap(), None);
}

#[tokio::test]
async fn a_key_retired_from_signing_still_verifies_what_it_signed() {
    let install = install().await;
    let (name, _, secret, _) = holder(&install, TokenScope::Everything).await;
    let answer = exchange(&install, Some((&name, &secret)), a_client_of_its_own()).await;
    let bearer = answer.body["token"].as_str().unwrap();

    let rotated = identity(
        &install,
        &format!("2027-01=bmV3ZXItc2lnbmluZy1rZXktYWxzby1sb25nLWVub3VnaA,{KEYS}"),
    );

    assert!(rotated.resolve(bearer).await.unwrap().is_some());
}

#[tokio::test]
async fn a_tampered_bearer_token_names_nobody() {
    let install = install().await;
    let (name, _, secret, _) = holder(&install, TokenScope::Everything).await;
    let answer = exchange(&install, Some((&name, &secret)), a_client_of_its_own()).await;
    let bearer = answer.body["token"].as_str().unwrap();
    let mut tampered = bearer.to_owned();
    tampered.pop();
    tampered.push(if bearer.ends_with('A') { 'B' } else { 'A' });

    assert_eq!(
        identity(&install, KEYS).resolve(&tampered).await.unwrap(),
        None
    );
}

#[tokio::test]
async fn a_bearer_token_whose_principal_is_not_its_token_s_owner_names_nobody() {
    let install = install().await;
    let (_, _, _, token) = holder(&install, TokenScope::Everything).await;
    let someone_else = PrincipalId::from_uuid(uuid::Uuid::now_v7());

    let forged = keys(KEYS).issue(someone_else, Some(token));

    assert_eq!(
        identity(&install, KEYS).resolve(&forged).await.unwrap(),
        None
    );
}

#[tokio::test]
async fn a_token_s_secret_as_the_bearer_names_its_owner_through_that_token() {
    let install = install().await;
    let (_, principal, secret, id) = holder(&install, TokenScope::Everything).await;

    let caller = secret_identity(&install)
        .resolve(&secret)
        .await
        .unwrap()
        .unwrap();

    assert_eq!((caller.principal(), caller.token()), (principal, Some(id)));
}

#[tokio::test]
async fn a_scoped_token_s_secret_reaches_no_further_than_its_scope() {
    let install = install().await;
    let team = Resource::repository(uuid::Uuid::now_v7());
    let (_, _, secret, _) = holder(&install, TokenScope::Only(vec![(team, Action::Read)])).await;

    let caller = secret_identity(&install)
        .resolve(&secret)
        .await
        .unwrap()
        .unwrap();

    assert!(caller.reaches(Action::Read, team));
    assert!(!caller.reaches(Action::Write, team));
}

#[tokio::test]
async fn a_revoked_token_s_secret_names_nobody() {
    let install = install().await;
    let (_, principal, secret, id) = holder(&install, TokenScope::Everything).await;
    revoke_token(&PostgresTokens::new(install.pool.clone()), principal, id)
        .await
        .unwrap();

    assert_eq!(
        secret_identity(&install).resolve(&secret).await.unwrap(),
        None
    );
}

#[tokio::test]
async fn a_secret_no_token_holds_names_nobody() {
    let install = install().await;

    let resolved = secret_identity(&install)
        .resolve(&TokenSecret::generate().to_text())
        .await
        .unwrap();

    assert_eq!(resolved, None);
}

#[tokio::test]
async fn the_secret_identity_still_resolves_a_bearer_token() {
    let install = install().await;
    let (name, principal, secret, _) = holder(&install, TokenScope::Everything).await;
    let answer = exchange(&install, Some((&name, &secret)), a_client_of_its_own()).await;

    let caller = secret_identity(&install)
        .resolve(answer.body["token"].as_str().unwrap())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(caller.principal(), principal);
}

#[tokio::test]
async fn the_bearer_token_identity_alone_never_takes_a_token_s_secret() {
    let install = install().await;
    let (_, _, secret, _) = holder(&install, TokenScope::Everything).await;

    assert_eq!(
        identity(&install, KEYS).resolve(&secret).await.unwrap(),
        None
    );
}
