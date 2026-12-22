//! How many artefacts the registry holds, and which it no longer holds: read by another context
//! through the registry's contract.

use crate::oci::Registry;

use axum::http::Method;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;
use vauban_registry::contract::HeldArtefacts;
use vauban_registry::infrastructure::postgres::PostgresArtefactHoldings;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn unheld(registry: &Registry) -> Vec<String> {
    registry
        .holdings()
        .unheld()
        .await
        .expect("the unheld artefacts are readable")
}

/// Holdings only this session reads: a table of its own hides the ones every other spec writes.
async fn holdings_of_its_own(held: &[(Uuid, Uuid)]) -> PostgresArtefactHoldings {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    let session = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .expect("the migrated database `just up` starts");
    sqlx::query("CREATE TEMPORARY TABLE holding (LIKE holding)")
        .execute(&session)
        .await
        .expect("a session keeps tables of its own");
    for (repository, artefact) in held {
        sqlx::query("INSERT INTO holding (repository_id, artefact_id) VALUES ($1, $2)")
            .bind(repository)
            .bind(artefact)
            .execute(&session)
            .await
            .expect("a holding is kept");
    }
    PostgresArtefactHoldings::new(session)
}

#[tokio::test]
async fn an_artefact_is_held_once_however_many_repositories_hold_it() {
    let (shared, alone) = (Uuid::now_v7(), Uuid::now_v7());
    let (one, another) = (Uuid::now_v7(), Uuid::now_v7());

    let holdings = holdings_of_its_own(&[(one, shared), (another, shared), (one, alone)]).await;

    assert_eq!(holdings.held_artefacts().await.expect("the count reads"), 2);
}

#[tokio::test]
async fn an_artefact_no_repository_holds_any_more_is_unheld() {
    let registry = Registry::start().await;
    let (_, digest) = registry.pushed_manifest("1.0").await;

    let uri = format!("/v2/{}/manifests/{digest}", registry.name);
    registry.send(Method::DELETE, &uri, &[], Vec::new()).await;

    assert!(unheld(&registry).await.contains(&digest));
}

#[tokio::test]
async fn an_artefact_a_repository_holds_is_not_unheld() {
    let registry = Registry::start().await;

    let (_, digest) = registry.pushed_manifest("1.0").await;

    assert!(!unheld(&registry).await.contains(&digest));
}
