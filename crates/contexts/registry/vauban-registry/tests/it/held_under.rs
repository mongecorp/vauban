//! The artefacts held under declared repositories, as a context counting them reads them.

use std::collections::HashMap;

use axum::Router;
use axum::http::{Method, StatusCode, Uri};
use axum::response::IntoResponse;
use vauban_registry::contract::{HeldArtefact, HeldUnder};
use vauban_registry::infrastructure::postgres::PostgresArtefactHoldings;

use crate::oci::{OCI_INDEX, Registry, image_index, serve};

const MIGRATION: &str = "postgres://vauban_migration:migration_pw@localhost:5432/vauban";

async fn authority_of(registry: &Registry) -> uuid::Uuid {
    sqlx::query_scalar("SELECT coalesce(declared_by, id) FROM repository WHERE name = $1")
        .bind(&registry.name)
        .fetch_one(&registry.pool())
        .await
        .expect("the repository is declared")
}

async fn held_under(registry: &Registry, authorities: &[uuid::Uuid]) -> Vec<String> {
    digests(&held(registry, Some(authorities)).await)
}

async fn held_anywhere(registry: &Registry) -> Vec<String> {
    digests(&held(registry, None).await)
}

async fn held(registry: &Registry, authorities: Option<&[uuid::Uuid]>) -> Vec<HeldArtefact> {
    PostgresArtefactHoldings::new(registry.pool())
        .held_under(authorities)
        .await
        .expect("the holdings are readable")
}

fn digests(held: &[HeldArtefact]) -> Vec<String> {
    held.iter()
        .map(|artefact| artefact.digest.clone())
        .collect()
}

/// Pushes `manifest` into `repository` under `tag`.
async fn pushed_into(registry: &Registry, repository: &str, tag: &str, manifest: Vec<u8>) {
    registry.holding_blobs_of(repository, &manifest).await;
    let uri = format!("/v2/{repository}/manifests/{tag}");
    let image = "application/vnd.oci.image.manifest.v1+json";
    let answer = registry
        .send(Method::PUT, &uri, &[("content-type", image)], manifest)
        .await;
    assert_eq!(answer.status, StatusCode::CREATED);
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

async fn pushed_as_an_index(registry: &Registry, document: &serde_json::Value) -> String {
    let document = serde_json::to_vec(document).expect("a JSON document");
    registry.pushed_index("index", &document).await;
    sha256_of(&document)
}

#[tokio::test]
async fn counts_the_images_an_index_lists_and_not_the_index() {
    let registry = Registry::start().await;
    let (first, first_digest) = registry.pushed_manifest("amd64").await;
    let (second, second_digest) = registry.pushed_manifest("arm64").await;
    let listed = [
        (first.as_slice(), first_digest.as_str()),
        (second.as_slice(), second_digest.as_str()),
    ];
    let index = serde_json::from_slice(&image_index(&listed)).expect("a JSON document");
    pushed_as_an_index(&registry, &index).await;

    let mut held = held_under(&registry, &[authority_of(&registry).await]).await;

    held.sort();
    let mut images = [first_digest, second_digest];
    images.sort();
    assert_eq!(held, images);
}

#[tokio::test]
async fn counts_a_manifest_that_references_more_than_it_lists() {
    let registry = Registry::start().await;
    let (_, digest) = registry.pushed_manifest("v1").await;
    let (other, _) = registry.image_manifest().await;
    let other: serde_json::Value = serde_json::from_slice(&other).expect("a JSON document");
    let mut listing = other.clone();
    listing["manifests"] = serde_json::json!([{
        "mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": digest, "size": 2,
    }]);
    let without_a_list = pushed_as_an_index(&registry, &other).await;
    let with_layers_and_a_list = pushed_as_an_index(&registry, &listing).await;

    let held = held_under(&registry, &[authority_of(&registry).await]).await;

    assert_eq!(
        [&without_a_list, &with_layers_and_a_list].map(|asked| held.contains(asked)),
        [true, true]
    );
}

/// A registry that fetched `document` from an upstream holding `blobs`, and the document's digest.
async fn fetched(document: &serde_json::Value, blobs: Vec<Vec<u8>>) -> (Registry, String) {
    let document = serde_json::to_vec(document).expect("a JSON document");
    let digest = sha256_of(&document);
    let mut served: HashMap<String, Vec<u8>> = blobs
        .into_iter()
        .map(|blob| (sha256_of(&blob), blob))
        .collect();
    served.insert("latest".to_owned(), document);
    let upstream = serve(Router::new().fallback(move |uri: Uri| {
        let asked = uri
            .path()
            .rsplit('/')
            .next()
            .and_then(|asked| served.get(asked));
        let answer = match asked {
            Some(content) => ([("content-type", OCI_INDEX)], content.clone()).into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        };
        async move { answer }
    }))
    .await;
    let registry = Registry::mirroring(&upstream.registry_url()).await;
    let uri = format!("/v2/{}/manifests/latest", registry.name);
    let answer = registry.send(Method::GET, &uri, &[], Vec::new()).await;
    assert_eq!(answer.status, StatusCode::OK);
    (registry, digest)
}

fn referencing_more_than_images() -> (serde_json::Value, Vec<Vec<u8>>) {
    let blobs = vec![b"{}".to_vec(), uuid::Uuid::now_v7().as_bytes().to_vec()];
    let described = |blob: &Vec<u8>| {
        serde_json::json!({
            "mediaType": "application/octet-stream", "digest": sha256_of(blob), "size": blob.len(),
        })
    };
    let document = serde_json::json!({
        "schemaVersion": 2, "mediaType": OCI_INDEX,
        "config": described(&blobs[0]),
        "layers": [described(&blobs[1])],
        "manifests": [described(&blobs[0]), described(&blobs[1])],
    });
    (document, blobs)
}

#[tokio::test]
async fn counts_a_fetched_manifest_that_references_more_than_images() {
    let (document, blobs) = referencing_more_than_images();
    let (registry, digest) = fetched(&document, blobs).await;

    let held = held_under(&registry, &[authority_of(&registry).await]).await;

    assert_eq!(held, [digest]);
}

#[tokio::test]
async fn counts_a_manifest_whose_blobs_were_held_before_their_repository_was_recorded() {
    let (document, blobs) = referencing_more_than_images();
    let (registry, digest) = fetched(&document, blobs).await;
    let url =
        std::env::var("VAUBAN_MIGRATION_DATABASE_URL").unwrap_or_else(|_| MIGRATION.to_owned());
    let migration = sqlx::PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts");
    sqlx::query(
        "DELETE FROM repository_blob USING repository
         WHERE repository.id = repository_blob.repository_id AND repository.name = $1",
    )
    .bind(&registry.name)
    .execute(&migration)
    .await
    .expect("which repository holds the blobs is forgotten");

    let held = held_under(&registry, &[authority_of(&registry).await]).await;

    assert_eq!(held, [digest]);
}

#[tokio::test]
async fn does_not_count_a_fetched_index_whose_images_nobody_asked_for() {
    let image = br#"{"schemaVersion":2}"#;
    let index = image_index(&[(image, &sha256_of(image))]);
    let index = serde_json::from_slice(&index).expect("a JSON document");
    let (registry, _) = fetched(&index, vec![]).await;

    let held = held_under(&registry, &[authority_of(&registry).await]).await;

    assert!(held.is_empty(), "{held:?}");
}

#[tokio::test]
async fn does_not_count_an_index_once_an_image_it_lists_is_deleted() {
    let registry = Registry::start().await;
    let (image, digest) = registry.pushed_manifest("v1").await;
    let index = image_index(&[(image.as_slice(), digest.as_str())]);
    registry.pushed_index("index", &index).await;
    registry.deleted_manifest(&digest).await;

    let held = held_under(&registry, &[authority_of(&registry).await]).await;

    assert!(held.is_empty(), "{held:?}");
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
async fn counts_an_image_tagged_as_the_signature_of_one_held_elsewhere() {
    let own = format!("held/{}", uuid::Uuid::now_v7().simple());
    let elsewhere = format!("{own}-elsewhere");
    let registry = Registry::declaring_all(&[own, elsewhere.clone()]).await;
    let (_, signed) = registry.pushed_manifest_into(&elsewhere, "v1").await;
    let image = pushed_under_the_tag_of(&registry, &signed, "sig").await;

    let held = held_under(&registry, &[authority_of(&registry).await]).await;

    assert_eq!(held, [image]);
}

#[tokio::test]
async fn counts_an_artefact_attached_in_one_repository_and_held_by_another() {
    let own = format!("held/{}", uuid::Uuid::now_v7().simple());
    let other = format!("{own}-other");
    let registry = Registry::declaring_all(&[own.clone(), other.clone()]).await;
    let (_, signed) = registry.pushed_manifest("v1").await;
    let (manifest, digest) = registry.image_manifest().await;
    let tag = format!("{}.sig", signed.replace(':', "-"));
    pushed_into(&registry, &own, &tag, manifest.clone()).await;
    let while_attached = held_anywhere(&registry).await.contains(&digest);

    pushed_into(&registry, &other, "v1", manifest).await;

    let held = held_anywhere(&registry).await.contains(&digest);
    assert_eq!((while_attached, held), (false, true));
}

#[tokio::test]
async fn says_an_artefact_released_only_where_a_repository_asked_about_is_immutable() {
    let team = format!("held/{}", uuid::Uuid::now_v7().simple());
    let released = format!("{team}-released");
    let registry = Registry::declaring_all(&[team, format!("{released};immutable")]).await;
    let (manifest, digest) = registry.pushed_manifest("v1").await;
    pushed_into(&registry, &released, "v1", manifest).await;
    let is_released = |held: Vec<HeldArtefact>| {
        let found = held.into_iter().find(|artefact| artefact.digest == digest);
        found.expect("the image is held").is_released
    };

    let anywhere = is_released(held(&registry, None).await);
    let by_the_team = is_released(held(&registry, Some(&[authority_of(&registry).await])).await);

    assert_eq!((anywhere, by_the_team), (true, false));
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
