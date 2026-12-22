//! `vauban maintain` publishes, once, the package each npm version held is held as, so that
//! composition adds it to bytes composed before their ingestion named it.

use crate::oci::Registry;

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use vauban_registry::application::publish_what_versions_are_held_as;
use vauban_registry::domain::PublishedVersion;
use vauban_registry::infrastructure::postgres::PostgresPackageVersions;

const BATCH: u64 = 2;

fn digest_of(tarball: &[u8]) -> String {
    let hex: String = Sha256::digest(tarball)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
}

/// A registry holding `left-pad@1.0.0`, and the digest of its tarball.
async fn holding_left_pad() -> (Registry, String) {
    let name = format!("npm/{}", uuid::Uuid::now_v7().simple());
    let registry = Registry::declaring_all(&[format!("{name};ecosystem=npm")]).await;
    let tarball = format!("left-pad {}", uuid::Uuid::now_v7()).into_bytes();
    registry
        .published(
            None,
            PublishedVersion {
                package: "left-pad".to_owned(),
                version: "1.0.0".to_owned(),
                tarball: tarball.clone(),
                integrity: "sha512-as-published".to_owned(),
                metadata: json!({ "name": "left-pad", "version": "1.0.0" }),
                tags: Vec::new(),
            },
        )
        .await
        .unwrap();
    (registry, digest_of(&tarball))
}

async fn held_as_published(registry: &Registry, digest: &str) -> Vec<Value> {
    sqlx::query_scalar(
        "SELECT payload FROM outbox WHERE topic = 'artefact.held_as' AND payload->>'digest' = $1",
    )
    .bind(digest)
    .fetch_all(&registry.pool())
    .await
    .expect("the outbox is readable")
}

async fn published(registry: &Registry) {
    publish_what_versions_are_held_as(&PostgresPackageVersions::new(registry.pool()), BATCH)
        .await
        .expect("the versions are readable");
}

#[tokio::test]
async fn publishes_the_package_a_held_version_is_held_as() {
    let (registry, digest) = holding_left_pad().await;

    published(&registry).await;

    assert_eq!(
        held_as_published(&registry, &digest)
            .await
            .iter()
            .map(|event| (event["repository"].clone(), event["held_as"].clone()))
            .collect::<Vec<_>>(),
        [(
            json!(registry.name),
            json!({ "ecosystem": "npm", "namespace": null, "name": "left-pad", "version": "1.0.0" })
        )]
    );
}

#[tokio::test]
async fn publishes_nothing_more_for_a_version_on_a_second_run() {
    let (registry, digest) = holding_left_pad().await;
    published(&registry).await;

    published(&registry).await;

    assert_eq!(held_as_published(&registry, &digest).await.len(), 1);
}
