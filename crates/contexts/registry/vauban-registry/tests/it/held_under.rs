//! The artefacts held under declared repositories, as a context counting them reads them.

use axum::http::{Method, StatusCode};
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
        .held_under(Some(authorities))
        .await
        .expect("the holdings are readable")
}

async fn held_anywhere(registry: &Registry) -> Vec<String> {
    PostgresArtefactHoldings::new(registry.pool())
        .held_under(None)
        .await
        .expect("the holdings are readable")
}

/// Pushes a manifest under the tag cosign keeps `kind` of `digest` under.
async fn pushed_under_the_tag_of(registry: &Registry, digest: &str, kind: &str) -> String {
    let (manifest, pushed) = registry.image_manifest().await;
    let tag = format!("{}.{kind}", digest.replace(':', "-"));
    let uri = format!("/v2/{}/manifests/{tag}", registry.name);
    let answer = registry
        .send(
            Method::PUT,
            &uri,
            &[("content-type", "application/vnd.oci.image.manifest.v1+json")],
            manifest,
        )
        .await;
    assert_eq!(answer.status, StatusCode::CREATED);
    pushed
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

#[tokio::test]
async fn counts_an_image_cosign_signed_under_its_tag_once() {
    let registry = Registry::start().await;
    let (_, digest) = registry.pushed_manifest("v1").await;
    let (signature, _) = registry.image_manifest().await;
    let tag = format!("{}.sig", digest.replace(':', "-"));
    let uri = format!("/v2/{}/manifests/{tag}", registry.name);
    let pushed = registry
        .send(
            Method::PUT,
            &uri,
            &[("content-type", "application/vnd.oci.image.manifest.v1+json")],
            signature,
        )
        .await;
    assert_eq!(pushed.status, StatusCode::CREATED);

    let held = held_under(&registry, &[authority_of(&registry).await]).await;

    assert_eq!(held, [digest]);
}

#[tokio::test]
async fn counts_an_image_once_across_the_install_whatever_is_attached_to_it() {
    let registry = Registry::start().await;
    let (image, digest) = registry.pushed_manifest("v1").await;
    let (_, sbom) = registry
        .pushed_referrer(&image, &digest, "application/spdx+json")
        .await;
    let (_, bundle) = registry
        .pushed_referrer(
            &image,
            &digest,
            "application/vnd.dev.sigstore.bundle.v0.3+json",
        )
        .await;
    let signature = pushed_under_the_tag_of(&registry, &digest, "sig").await;
    let attestation = pushed_under_the_tag_of(&registry, &digest, "att").await;

    let held = held_anywhere(&registry).await;

    assert_eq!(
        [&digest, &sbom, &bundle, &signature, &attestation].map(|asked| held.contains(asked)),
        [true, false, false, false, false]
    );
}

#[tokio::test]
async fn counts_an_npm_version_and_a_maven_release_across_the_install() {
    let npm = Registry::declaring_all(&[format!(
        "npm/{};ecosystem=npm",
        uuid::Uuid::now_v7().simple()
    )])
    .await;
    let tarball = format!("left-pad {}", uuid::Uuid::now_v7()).into_bytes();
    npm.published(
        None,
        vauban_registry::domain::PublishedVersion {
            package: "left-pad".to_owned(),
            version: "1.0.0".to_owned(),
            tarball: tarball.clone(),
            integrity: "sha512-of-1.0.0".to_owned(),
            metadata: serde_json::json!({ "name": "left-pad", "version": "1.0.0" }),
            tags: vec!["latest".to_owned()],
        },
    )
    .await
    .expect("the version is published");
    let maven = Registry::declaring_all(&[format!(
        "java/{};ecosystem=maven",
        uuid::Uuid::now_v7().simple()
    )])
    .await;
    let jar = format!("a jar {}", uuid::Uuid::now_v7()).into_bytes();
    maven
        .deployed(
            None,
            vauban_registry::domain::MavenCoordinates {
                group: "com.acme".to_owned(),
                artifact: "billing-core".to_owned(),
                version: "1.0".to_owned(),
                classifier: None,
                extension: "jar".to_owned(),
            },
            &jar,
        )
        .await
        .expect("the jar is deployed");

    let held = held_anywhere(&npm).await;

    assert_eq!(
        [&tarball, &jar].map(|bytes| held.contains(&sha256_of(bytes))),
        [true, true]
    );
}

fn sha256_of(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    let hex: String = sha2::Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
}
