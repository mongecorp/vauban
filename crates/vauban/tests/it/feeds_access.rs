//! Who may read the advisory feeds, as the real authorisation decides it over real grants.

use sqlx::PgPool;
use uuid::Uuid;
use vauban_identity::application::{Grants, LocalAuthorisation};
use vauban_identity::domain::Grant;
use vauban_identity::infrastructure::postgres::PostgresGrants;
use vauban_identity_contract::{Action, Caller, PrincipalId, Resource};
use vauban_intel::application::port::FeedsAccess;
use vauban_intel::infrastructure::authorised_feeds_access::AuthorisedFeedsAccess;

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn grants() -> PostgresGrants {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned());
    PostgresGrants::new(
        PgPool::connect(&url)
            .await
            .expect("the migrated database `just up` starts"),
    )
}

/// A principal of its own, granted `action` on `resource`.
async fn holding(grants: &PostgresGrants, action: Action, resource: Resource) -> PrincipalId {
    let principal = PrincipalId::from_uuid(Uuid::now_v7());
    let grant = Grant::new(principal, action, resource).expect("the grant is valid");
    grants.give(&grant).await.expect("the grant is kept");
    principal
}

#[tokio::test]
async fn an_install_administrator_may_read_the_feeds() {
    let grants = grants().await;
    let administrator = holding(&grants, Action::Administer, Resource::install()).await;
    let access = AuthorisedFeedsAccess::new(LocalAuthorisation::new(grants));

    assert!(
        access
            .may_read(&Caller::unscoped(administrator))
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn a_reader_of_a_repository_may_not_read_the_feeds() {
    let grants = grants().await;
    let reader = holding(&grants, Action::Read, Resource::repository(Uuid::now_v7())).await;
    let access = AuthorisedFeedsAccess::new(LocalAuthorisation::new(grants));

    assert!(!access.may_read(&Caller::unscoped(reader)).await.unwrap());
}

#[tokio::test]
async fn a_credential_scoped_short_of_administering_reads_no_feeds() {
    let grants = grants().await;
    let administrator = holding(&grants, Action::Administer, Resource::install()).await;
    let access = AuthorisedFeedsAccess::new(LocalAuthorisation::new(grants));
    let scoped = Caller::scoped(
        administrator,
        vec![(Resource::repository(Uuid::now_v7()), Action::Read)],
    );

    assert!(!access.may_read(&scoped).await.unwrap());
}
