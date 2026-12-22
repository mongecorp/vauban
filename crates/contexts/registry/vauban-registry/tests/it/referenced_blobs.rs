//! Counts lower than what references a blob are raised, whatever kind of reference it is.

use crate::oci::{self, Registry};

use vauban_registry::contract::ReferencedBlobs;
use vauban_registry::domain::PublishedVersion;
use vauban_registry::infrastructure::postgres::PostgresReferencedBlobs;

async fn counted_as(registry: &Registry, digest: &str, count: i64) {
    sqlx::query("UPDATE blob SET reference_count = $2 WHERE digest = $1")
        .bind(digest)
        .bind(count)
        .execute(&registry.pool())
        .await
        .expect("the count is set");
}

async fn raised(registry: &Registry) {
    let references = PostgresReferencedBlobs::new(registry.pool());
    let raised = references.raise_low_counts().await;
    raised.expect("the references are readable");
}

#[tokio::test]
async fn a_layer_two_manifests_hold_counts_two_again() {
    let registry = Registry::start().await;
    let (layer, _) = registry.stored_blob(512).await;
    registry.pushed_manifest_over(&layer, "a").await;
    registry.pushed_manifest_over(&layer, "b").await;
    counted_as(&registry, &layer, 0).await;

    raised(&registry).await;

    assert_eq!(registry.reference_count(&layer).await, Some(2));
}

#[tokio::test]
async fn a_tarball_an_npm_version_holds_counts_one_again() {
    let registry = Registry::start().await;
    let tarball = uuid::Uuid::now_v7().as_bytes().to_vec();
    registry
        .published(
            None,
            PublishedVersion {
                package: "left-pad".to_owned(),
                version: "1.0.0".to_owned(),
                tarball: tarball.clone(),
                integrity: "sha512-as-published".to_owned(),
                metadata: serde_json::json!({}),
                tags: Vec::new(),
            },
        )
        .await
        .expect("published");
    let digest = oci::blob_digest(&tarball);
    counted_as(&registry, &digest, 0).await;

    raised(&registry).await;

    assert_eq!(registry.reference_count(&digest).await, Some(1));
}

#[tokio::test]
async fn a_count_too_high_is_left_alone() {
    let registry = Registry::start().await;
    let (layer, _) = registry.stored_blob(512).await;
    registry.pushed_manifest_over(&layer, "a").await;
    counted_as(&registry, &layer, 5).await;

    raised(&registry).await;

    assert_eq!(registry.reference_count(&layer).await, Some(5));
}

#[tokio::test]
async fn pushes_at_the_same_time_leave_the_count_exact() {
    let registry = Registry::start().await;
    let (layer, _) = registry.stored_blob(512).await;
    registry.pushed_manifest_over(&layer, "first").await;
    counted_as(&registry, &layer, 0).await;

    tokio::join!(
        raised(&registry),
        registry.pushed_manifest_over(&layer, "second"),
        registry.pushed_manifest_over(&layer, "third"),
        raised(&registry),
    );

    raised(&registry).await;
    assert_eq!(registry.reference_count(&layer).await, Some(3));
}

#[tokio::test]
async fn the_holders_of_a_blob_are_the_repositories_that_reference_it() {
    let registry = Registry::start().await;
    let (layer, _) = registry.stored_blob(512).await;
    let digest = layer.parse().expect("a digest");
    let references = PostgresReferencedBlobs::new(registry.pool());

    let before = references.holders(&digest).await.expect("an answer");
    registry.pushed_manifest_over(&layer, "a").await;
    let after = references.holders(&digest).await.expect("an answer");

    assert_eq!((before, after), (vec![], vec![registry.name.clone()]));
}
