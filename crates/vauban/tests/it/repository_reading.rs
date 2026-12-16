//! Which repositories the registry lists and shows a caller, as declared grants decide.

use sqlx::PgPool;
use vauban_identity::application::{Grants, Holder, LocalAuthorisation, declare_repository_grants};
use vauban_identity::domain::Grant;
use vauban_identity::infrastructure::postgres::{PostgresGrants, PostgresPrincipals};
use vauban_identity_contract::{Action, Caller, PrincipalId, Resource};
use vauban_registry::application::port::RepositoryReading;
use vauban_registry::contract::ReadableAuthorities;
use vauban_registry::domain::RepositoryId;
use vauban_registry::infrastructure::authorised_reading::AuthorisedReading;

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

async fn readable_by_anyone(pool: &PgPool) -> RepositoryId {
    let authority = uuid::Uuid::now_v7();
    declare_repository_grants(
        &PostgresPrincipals::new(pool.clone()),
        &PostgresGrants::new(pool.clone()),
        Resource::repository(authority),
        &[(Action::Read, Holder::Anyone)],
    )
    .await
    .expect("the grants are declared");
    RepositoryId::from_uuid(authority)
}

fn reading(pool: &PgPool) -> impl RepositoryReading {
    AuthorisedReading::new(LocalAuthorisation::new(PostgresGrants::new(pool.clone())))
}

fn authorities(pool: &PgPool) -> impl ReadableAuthorities {
    AuthorisedReading::new(LocalAuthorisation::new(PostgresGrants::new(pool.clone())))
}

fn scoped_elsewhere() -> Caller {
    Caller::scoped(
        PrincipalId::from_uuid(uuid::Uuid::now_v7()),
        vec![(Resource::repository(uuid::Uuid::now_v7()), Action::Read)],
    )
}

#[tokio::test]
async fn a_caller_is_listed_a_repository_its_grants_let_it_read() {
    let pool = pool().await;
    let authority = readable_by_anyone(&pool).await;

    let readable = reading(&pool).readable(&Caller::anonymous()).await.unwrap();

    assert!(readable.contains(&authority));
}

#[tokio::test]
async fn a_credential_s_scope_narrows_the_repositories_its_caller_is_listed() {
    let pool = pool().await;
    let authority = readable_by_anyone(&pool).await;

    let readable = reading(&pool).readable(&scoped_elsewhere()).await.unwrap();

    assert!(!readable.contains(&authority));
}

#[tokio::test]
async fn a_caller_is_shown_a_repository_its_grants_let_it_read() {
    let pool = pool().await;
    let authority = readable_by_anyone(&pool).await;

    assert!(
        reading(&pool)
            .may_read(&Caller::anonymous(), authority)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn a_caller_is_shown_no_repository_without_a_grant() {
    let pool = pool().await;
    let ungranted = RepositoryId::from_uuid(uuid::Uuid::now_v7());

    assert!(
        !reading(&pool)
            .may_read(&Caller::anonymous(), ungranted)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn a_credential_s_scope_narrows_the_repositories_its_caller_is_shown() {
    let pool = pool().await;
    let authority = readable_by_anyone(&pool).await;

    assert!(
        !reading(&pool)
            .may_read(&scoped_elsewhere(), authority)
            .await
            .unwrap()
    );
}

/// A repository whose read is granted to `principal`.
async fn readable_by(pool: &PgPool, principal: PrincipalId) -> RepositoryId {
    let authority = uuid::Uuid::now_v7();
    PostgresGrants::new(pool.clone())
        .give(
            &Grant::new(principal, Action::Read, Resource::repository(authority))
                .expect("read can be granted on a repository"),
        )
        .await
        .expect("the grant is kept");
    RepositoryId::from_uuid(authority)
}

/// Whether listing and showing agree on every repository given, for `caller`.
async fn listing_agrees_with_showing(
    pool: &PgPool,
    caller: &Caller,
    repositories: &[RepositoryId],
) {
    let reading = reading(pool);
    let listed = reading.readable(caller).await.unwrap();
    for repository in repositories {
        assert_eq!(
            listed.contains(repository),
            reading.may_read(caller, *repository).await.unwrap(),
            "listing and showing disagree on {repository:?}"
        );
    }
}

#[tokio::test]
async fn listing_and_showing_agree_on_every_repository_a_principal_may_or_may_not_read() {
    let pool = pool().await;
    let principal = PrincipalId::from_uuid(uuid::Uuid::now_v7());
    let someone_else = PrincipalId::from_uuid(uuid::Uuid::now_v7());
    let repositories = [
        readable_by_anyone(&pool).await,
        readable_by(&pool, principal).await,
        readable_by(&pool, someone_else).await,
        RepositoryId::from_uuid(uuid::Uuid::now_v7()),
    ];

    listing_agrees_with_showing(&pool, &Caller::unscoped(principal), &repositories).await;
    listing_agrees_with_showing(&pool, &Caller::anonymous(), &repositories).await;
    listing_agrees_with_showing(&pool, &scoped_elsewhere(), &repositories).await;
}

#[tokio::test]
async fn another_context_reads_the_authorities_a_caller_may_read() {
    let pool = pool().await;
    let authority = readable_by_anyone(&pool).await;

    let readable = authorities(&pool)
        .readable(&Caller::anonymous())
        .await
        .unwrap();

    assert!(readable.contains(&authority.as_uuid()));
}

#[tokio::test]
async fn another_context_reads_no_authority_a_credential_s_scope_leaves_out() {
    let pool = pool().await;
    let authority = readable_by_anyone(&pool).await;

    let readable = authorities(&pool)
        .readable(&scoped_elsewhere())
        .await
        .unwrap();

    assert!(!readable.contains(&authority.as_uuid()));
}
