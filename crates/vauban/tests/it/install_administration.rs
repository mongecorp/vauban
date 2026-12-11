//! Who administers the install, as the real authorisation decides it over real grants: the gate
//! on how the install is operated, for the routes assembled in the API and those storage answers.

use sqlx::PgPool;
use uuid::Uuid;
use vauban_api::{AuthorisedAdministration, InstallAdministration};
use vauban_identity::application::{Grants, LocalAuthorisation};
use vauban_identity::domain::Grant;
use vauban_identity::infrastructure::postgres::PostgresGrants;
use vauban_identity_contract::{Action, Caller, PrincipalId, Resource};
use vauban_storage::application::port::InstallAdministration as StorageAdministering;
use vauban_storage::infrastructure::AuthorisedAdministration as StorageAdministration;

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
async fn an_install_administrator_administers_the_install() {
    let grants = grants().await;
    let administrator = holding(&grants, Action::Administer, Resource::install()).await;
    let administration = AuthorisedAdministration::new(LocalAuthorisation::new(grants));

    assert!(
        administration
            .is_administering(&Caller::unscoped(administrator))
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn a_reader_of_a_repository_does_not() {
    let grants = grants().await;
    let reader = holding(&grants, Action::Read, Resource::repository(Uuid::now_v7())).await;
    let administration = AuthorisedAdministration::new(LocalAuthorisation::new(grants));

    assert!(
        !administration
            .is_administering(&Caller::unscoped(reader))
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn a_credential_scoped_short_of_administering_does_not() {
    let grants = grants().await;
    let administrator = holding(&grants, Action::Administer, Resource::install()).await;
    let administration = AuthorisedAdministration::new(LocalAuthorisation::new(grants));
    let scoped = Caller::scoped(
        administrator,
        vec![(Resource::repository(Uuid::now_v7()), Action::Read)],
    );

    assert!(!administration.is_administering(&scoped).await.unwrap());
}

#[tokio::test]
async fn storage_counts_an_install_administrator_as_administering() {
    let grants = grants().await;
    let administrator = holding(&grants, Action::Administer, Resource::install()).await;
    let administration = StorageAdministration::new(LocalAuthorisation::new(grants));

    assert!(
        StorageAdministering::is_administering(&administration, &Caller::unscoped(administrator))
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn storage_counts_a_reader_of_a_repository_as_not_administering() {
    let grants = grants().await;
    let reader = holding(&grants, Action::Read, Resource::repository(Uuid::now_v7())).await;
    let administration = StorageAdministration::new(LocalAuthorisation::new(grants));

    assert!(
        !StorageAdministering::is_administering(&administration, &Caller::unscoped(reader))
            .await
            .unwrap()
    );
}
