//! Whether a lineage caller may read what a repository holds, as declared grants decide a pull
//! (VFR-10, D-38).

use sqlx::PgPool;
use vauban_composition::application::port::RepositoryReading;
use vauban_composition::infrastructure::AuthorisedReading;
use vauban_identity::application::{Holder, LocalAuthorisation, declare_repository_grants};
use vauban_identity::infrastructure::postgres::{PostgresGrants, PostgresPrincipals};
use vauban_identity_contract::{Action, Caller, PrincipalId, Resource};

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

async fn readable_by_anyone(pool: &PgPool) -> uuid::Uuid {
    let authority = uuid::Uuid::now_v7();
    declare_repository_grants(
        &PostgresPrincipals::new(pool.clone()),
        &PostgresGrants::new(pool.clone()),
        Resource::repository(authority),
        &[(Action::Read, Holder::Anyone)],
    )
    .await
    .expect("the grants are declared");
    authority
}

fn reading(pool: &PgPool) -> impl RepositoryReading {
    AuthorisedReading::new(LocalAuthorisation::new(PostgresGrants::new(pool.clone())))
}

async fn may_read(pool: &PgPool, caller: &Caller, authority: uuid::Uuid) -> bool {
    reading(pool)
        .may_read(caller, authority)
        .await
        .expect("the grants are readable")
}

#[tokio::test]
async fn a_caller_reads_what_a_repository_s_grants_let_it_read() {
    let pool = pool().await;
    let authority = readable_by_anyone(&pool).await;

    assert!(may_read(&pool, &Caller::anonymous(), authority).await);
}

#[tokio::test]
async fn a_caller_reads_nothing_of_a_repository_without_a_grant() {
    let pool = pool().await;

    assert!(!may_read(&pool, &Caller::anonymous(), uuid::Uuid::now_v7()).await);
}

#[tokio::test]
async fn a_credential_s_scope_narrows_what_its_caller_reads() {
    let pool = pool().await;
    let authority = readable_by_anyone(&pool).await;
    let narrowed = Caller::scoped(
        PrincipalId::from_uuid(uuid::Uuid::now_v7()),
        vec![(Resource::repository(uuid::Uuid::now_v7()), Action::Read)],
    );

    assert!(!may_read(&pool, &narrowed, authority).await);
}
