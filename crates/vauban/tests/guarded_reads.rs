//! Who may do what on a repository, as declared grants decide it (VFR-22, VADR-017, VADR-029).

use std::time::Duration;

use sqlx::PgPool;
use vauban_ecosystem::contract::Ecosystem;
use vauban_identity::application::{Holder, LocalAuthorisation, declare_repository_grants};
use vauban_identity::infrastructure::postgres::{
    PostgresGrants, PostgresPrincipals, PostgresTokens,
};
use vauban_identity::infrastructure::registry_token::TokenIdentity;
use vauban_identity_contract::{Action, Caller, Resource};
use vauban_registry::application::port::{Access, RepositoryAccess};
use vauban_registry::domain::Repository;
use vauban_registry::infrastructure::repository_access::AuthorisedAccess;

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const KEYS: &str = "test=c2lnbmluZy1rZXktb25lLXRoYXQtaXMtbG9uZy1lbm91Z2g";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

fn declared() -> Repository {
    let name = format!("reads/{}", uuid::Uuid::now_v7().simple());
    Repository::local(name.parse().unwrap(), Ecosystem::Oci)
}

fn resource(repository: &Repository) -> Resource {
    Resource::repository(repository.authority().as_uuid())
}

async fn declare(pool: &PgPool, repository: &Repository, holders: &[(Action, Holder)]) {
    declare_repository_grants(
        &PostgresPrincipals::new(pool.clone()),
        &PostgresGrants::new(pool.clone()),
        resource(repository),
        holders,
    )
    .await
    .unwrap();
}

fn access(pool: &PgPool) -> impl RepositoryAccess {
    AuthorisedAccess::new(
        TokenIdentity::new(
            PostgresTokens::new(pool.clone()),
            KEYS.parse().unwrap(),
            Duration::ZERO,
        ),
        LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
    )
}

#[tokio::test]
async fn nobody_reads_a_repository_without_a_grant() {
    let pool = pool().await;

    let decided = access(&pool)
        .decide(&Caller::anonymous(), Action::Read, &declared())
        .await;

    assert_eq!(decided, Access::Refused);
}

#[tokio::test]
async fn anyone_reads_a_repository_declared_anonymous_read() {
    let pool = pool().await;
    let repository = declared();
    declare(&pool, &repository, &[(Action::Read, Holder::Anyone)]).await;

    let decided = access(&pool)
        .decide(&Caller::anonymous(), Action::Read, &repository)
        .await;

    assert_eq!(decided, Access::Granted);
}

#[tokio::test]
async fn undeclaring_anonymous_read_takes_the_grant_back() {
    let pool = pool().await;
    let repository = declared();
    declare(&pool, &repository, &[(Action::Read, Holder::Anyone)]).await;
    declare(&pool, &repository, &[]).await;

    let decided = access(&pool)
        .decide(&Caller::anonymous(), Action::Read, &repository)
        .await;

    assert_eq!(decided, Access::Refused);
}

#[tokio::test]
async fn a_repository_below_a_declared_one_is_read_by_the_declared_one_s_grants() {
    let pool = pool().await;
    let remote = declared();
    let below = Repository::local(
        format!("{}/library/alpine", remote.name()).parse().unwrap(),
        Ecosystem::Oci,
    )
    .below(&remote);
    declare(&pool, &remote, &[(Action::Read, Holder::Anyone)]).await;

    let decided = access(&pool)
        .decide(&Caller::anonymous(), Action::Read, &below)
        .await;

    assert_eq!(decided, Access::Granted);
}

#[tokio::test]
async fn a_token_s_scope_narrows_what_its_principal_may_do() {
    let pool = pool().await;
    let repository = declared();
    declare(&pool, &repository, &[(Action::Read, Holder::Anyone)]).await;
    let narrowed = Caller::scoped(
        vauban_identity_contract::PrincipalId::from_uuid(uuid::Uuid::now_v7()),
        vec![(Resource::repository(uuid::Uuid::now_v7()), Action::Read)],
    );

    let decided = access(&pool)
        .decide(&narrowed, Action::Read, &repository)
        .await;

    assert_eq!(decided, Access::Refused);
}
