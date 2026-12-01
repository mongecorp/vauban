//! Who may read a repository, as the identity context's grants decide it (VFR-22, VADR-017).

use sqlx::PgPool;
use vauban_ecosystem::contract::Ecosystem;
use vauban_identity::application::{LocalAuthorisation, open_to_anonymous_reads};
use vauban_identity::infrastructure::postgres::PostgresGrants;
use vauban_identity_contract::{PrincipalId, Resource};
use vauban_registry::application::port::{Access, ReadAccess};
use vauban_registry::domain::Repository;
use vauban_registry::infrastructure::read_access::AuthorisedReads;

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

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

#[tokio::test]
async fn nobody_reads_a_repository_without_a_grant() {
    let reads = AuthorisedReads::new(LocalAuthorisation::new(PostgresGrants::new(pool().await)));

    let access = reads.to(PrincipalId::ANONYMOUS, &declared()).await;

    assert_eq!(access, Access::Refused);
}

#[tokio::test]
async fn anyone_reads_a_repository_open_to_anonymous_reads() {
    let grants = PostgresGrants::new(pool().await);
    let repository = declared();
    open_to_anonymous_reads(&grants, resource(&repository), true)
        .await
        .unwrap();
    let reads = AuthorisedReads::new(LocalAuthorisation::new(grants));

    let access = reads.to(PrincipalId::ANONYMOUS, &repository).await;

    assert_eq!(access, Access::Granted);
}

#[tokio::test]
async fn closing_a_repository_to_anonymous_reads_takes_the_grant_back() {
    let grants = PostgresGrants::new(pool().await);
    let repository = declared();
    open_to_anonymous_reads(&grants, resource(&repository), true)
        .await
        .unwrap();
    open_to_anonymous_reads(&grants, resource(&repository), false)
        .await
        .unwrap();
    let reads = AuthorisedReads::new(LocalAuthorisation::new(grants));

    let access = reads.to(PrincipalId::ANONYMOUS, &repository).await;

    assert_eq!(access, Access::Refused);
}

#[tokio::test]
async fn a_repository_below_a_declared_one_is_read_by_the_declared_one_s_grants() {
    let grants = PostgresGrants::new(pool().await);
    let remote = declared();
    let below = Repository::local(
        format!("{}/library/alpine", remote.name()).parse().unwrap(),
        Ecosystem::Oci,
    )
    .below(&remote);
    open_to_anonymous_reads(&grants, resource(&remote), true)
        .await
        .unwrap();
    let reads = AuthorisedReads::new(LocalAuthorisation::new(grants));

    let access = reads.to(PrincipalId::ANONYMOUS, &below).await;

    assert_eq!(access, Access::Granted);
}
