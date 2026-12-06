//! Who may read a denial, as the real authorisation decides it over real grants (D-41).

use sqlx::PgPool;
use uuid::Uuid;
use vauban_identity::application::{Grants, LocalAuthorisation};
use vauban_identity::domain::Grant;
use vauban_identity::infrastructure::postgres::PostgresGrants;
use vauban_identity_contract::{Action, Caller, PrincipalId, Resource};
use vauban_policy::application::port::DenialAccess;
use vauban_policy::infrastructure::AuthorisedDenialAccess;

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
async fn holding(grants: &PostgresGrants, action: Action, resource: Resource) -> Caller {
    let principal = PrincipalId::from_uuid(Uuid::now_v7());
    let grant = Grant::new(principal, action, resource).expect("the grant is valid");
    grants.give(&grant).await.expect("the grant is kept");
    Caller::unscoped(principal)
}

#[tokio::test]
async fn a_reader_of_the_repository_may_read_its_denial() {
    let (grants, authority) = (grants().await, Uuid::now_v7());
    let reader = holding(&grants, Action::Read, Resource::repository(authority)).await;
    let access = AuthorisedDenialAccess::new(LocalAuthorisation::new(grants));
    assert!(access.may_read(&reader, Some(authority)).await.unwrap());
}

#[tokio::test]
async fn a_reader_of_another_repository_may_not_read_it() {
    let grants = grants().await;
    let reader = holding(&grants, Action::Read, Resource::repository(Uuid::now_v7())).await;
    let access = AuthorisedDenialAccess::new(LocalAuthorisation::new(grants));
    assert!(
        !access
            .may_read(&reader, Some(Uuid::now_v7()))
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn a_denial_kept_without_its_authority_is_read_only_by_an_install_administrator() {
    let grants = grants().await;
    let administrator = holding(&grants, Action::Administer, Resource::install()).await;
    let reader = holding(&grants, Action::Read, Resource::repository(Uuid::now_v7())).await;
    let access = AuthorisedDenialAccess::new(LocalAuthorisation::new(grants));
    assert_eq!(
        (
            access.may_read(&administrator, None).await.unwrap(),
            access.may_read(&reader, None).await.unwrap()
        ),
        (true, false)
    );
}

#[tokio::test]
async fn a_token_scoped_away_from_the_repository_may_not_read_its_denial() {
    let (grants, authority) = (grants().await, Uuid::now_v7());
    let reader = holding(&grants, Action::Read, Resource::repository(authority)).await;
    let scoped_elsewhere = Caller::scoped(
        reader.principal(),
        vec![(Resource::repository(Uuid::now_v7()), Action::Read)],
    );
    let access = AuthorisedDenialAccess::new(LocalAuthorisation::new(grants));
    assert!(
        !access
            .may_read(&scoped_elsewhere, Some(authority))
            .await
            .unwrap()
    );
}
