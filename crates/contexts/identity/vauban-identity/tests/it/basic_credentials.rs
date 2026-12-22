//! A name and a Vauban token sent as Basic credentials, as Maven and Gradle send them after a
//! challenge: checked as the registry's token endpoint checks them.

use std::net::IpAddr;
use std::time::Duration;

use sqlx::PgPool;
use vauban_identity::application::{Tokens, bootstrap_principal, revoke_token};
use vauban_identity::domain::{Password, TokenKind, TokenScope, TokenSecret, TokenTerms};
use vauban_identity::infrastructure::passwords::Argon2Passwords;
use vauban_identity::infrastructure::postgres::{
    PostgresPrincipals, PostgresSignInThrottle, PostgresTokens,
};
use vauban_identity::infrastructure::registry_token::TokenBasicCredentials;
use vauban_identity_contract::{BasicCredentials, BasicSignIn, PrincipalId};

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const PASSWORD: &str = "a long enough password";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

fn credentials(pool: &PgPool) -> TokenBasicCredentials<PostgresTokens, PostgresSignInThrottle> {
    TokenBasicCredentials::new(
        PostgresTokens::new(pool.clone()),
        PostgresSignInThrottle::new(pool.clone()),
    )
}

/// A unique local IPv6 /64, which the throttle counts as one client.
fn a_client_of_its_own() -> IpAddr {
    let [.., a, b, c, d] = uuid::Uuid::now_v7().as_u128().to_be_bytes();
    std::net::Ipv6Addr::new(
        0xfd00,
        u16::from_be_bytes([a, b]),
        u16::from_be_bytes([c, d]),
        0,
        0,
        0,
        0,
        1,
    )
    .into()
}

/// A principal of its own, whose password is [`PASSWORD`], holding one token; answers its name,
/// principal, the token's secret and the token's id.
async fn holder(pool: &PgPool) -> (String, PrincipalId, String, uuid::Uuid) {
    let name = format!("ci-{}", uuid::Uuid::now_v7().simple());
    let principals = PostgresPrincipals::new(pool.clone());
    bootstrap_principal(
        &principals,
        &Argon2Passwords::new(1),
        &name.parse().expect("a valid name"),
        &Password::new(PASSWORD.to_owned()),
    )
    .await
    .expect("the principal is kept");
    let principal = {
        use vauban_identity::application::Principals;
        principals
            .credential(&name.parse().expect("a valid name"))
            .await
            .expect("the principals answer")
            .expect("the principal just kept")
            .principal
    };
    let terms = TokenTerms::new(
        principal,
        "maven".parse().expect("a valid token name"),
        TokenKind::Personal,
        TokenScope::Everything,
        Duration::from_secs(30 * 24 * 60 * 60),
    )
    .expect("valid terms");
    let secret = TokenSecret::generate();
    let token = PostgresTokens::new(pool.clone())
        .mint(&terms, &secret.hash())
        .await
        .expect("the tokens answer")
        .expect("the token is minted");
    (name, principal, secret.to_text(), token.id)
}

async fn signed_in(pool: &PgPool, name: &str, token: &str) -> BasicSignIn {
    credentials(pool)
        .sign_in(name, token, a_client_of_its_own())
        .await
        .expect("identity answers")
}

#[tokio::test]
async fn a_token_signs_its_owner_in_through_that_token() {
    let pool = pool().await;
    let (name, principal, secret, token) = holder(&pool).await;

    let signed_in = signed_in(&pool, &name, &secret).await;

    assert!(matches!(
        signed_in,
        BasicSignIn::Caller(caller) if caller.principal() == principal && caller.token() == Some(token)
    ));
}

#[tokio::test]
async fn refuses_a_token_sent_under_another_name() {
    let pool = pool().await;
    let (_, _, secret, _) = holder(&pool).await;
    let (other, _, _, _) = holder(&pool).await;

    assert_eq!(
        signed_in(&pool, &other, &secret).await,
        BasicSignIn::Refused
    );
}

#[tokio::test]
async fn refuses_the_account_s_password() {
    let pool = pool().await;
    let (name, _, _, _) = holder(&pool).await;

    assert_eq!(
        signed_in(&pool, &name, PASSWORD).await,
        BasicSignIn::Refused
    );
}

#[tokio::test]
async fn refuses_a_revoked_token() {
    let pool = pool().await;
    let (name, principal, secret, token) = holder(&pool).await;
    revoke_token(&PostgresTokens::new(pool.clone()), principal, token)
        .await
        .expect("the token is revoked");

    assert_eq!(signed_in(&pool, &name, &secret).await, BasicSignIn::Refused);
}

#[tokio::test]
async fn after_five_wrong_tokens_for_a_name_a_wrong_token_waits() {
    let pool = pool().await;
    let (name, _, _, _) = holder(&pool).await;
    for _ in 0..5 {
        signed_in(&pool, &name, "wrong").await;
    }

    assert!(matches!(
        signed_in(&pool, &name, "wrong").await,
        BasicSignIn::Throttled(_)
    ));
}
