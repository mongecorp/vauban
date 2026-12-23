//! The artefacts held under declared repositories, as a context counting them reads them.

use vauban_registry::contract::HeldUnder;
use vauban_registry::infrastructure::postgres::PostgresArtefactHoldings;

use crate::oci::Registry;

async fn authority_of(registry: &Registry) -> uuid::Uuid {
    sqlx::query_scalar("SELECT coalesce(declared_by, id) FROM repository WHERE name = $1")
        .bind(&registry.name)
        .fetch_one(&registry.pool())
        .await
        .expect("the repository is declared")
}

async fn held_under(registry: &Registry, authorities: &[uuid::Uuid]) -> Vec<String> {
    PostgresArtefactHoldings::new(registry.pool())
        .held_under(authorities)
        .await
        .expect("the holdings are readable")
}

#[tokio::test]
async fn counts_an_image_held_under_a_repository_once_without_what_is_attached_to_it() {
    let registry = Registry::start().await;
    let (image, digest) = registry.pushed_manifest("v1").await;
    registry
        .pushed_referrer(&image, &digest, "application/spdx+json")
        .await;

    let held = held_under(&registry, &[authority_of(&registry).await]).await;

    assert_eq!(held, [digest]);
}

#[tokio::test]
async fn counts_nothing_held_under_a_repository_not_asked_about() {
    let registry = Registry::start().await;
    registry.pushed_manifest("v1").await;

    assert!(
        held_under(&registry, &[uuid::Uuid::now_v7()])
            .await
            .is_empty()
    );
}
