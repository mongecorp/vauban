//! The artefacts the registry holds, as another context counting them reads them through the
//! registry's contract.

use std::collections::HashMap;

use axum::http::{Method, StatusCode};
use uuid::Uuid;
use vauban_registry::contract::HeldArtefacts;

use crate::oci::Registry;

const IMAGE: &str = "application/vnd.oci.image.manifest.v1+json";

/// Each artefact held under `authorities`, or anywhere, by digest, and whether it is released.
async fn held(registry: &Registry, authorities: Option<&[Uuid]>) -> HashMap<String, bool> {
    let held = registry
        .holdings()
        .held_artefacts(authorities)
        .await
        .expect("the held artefacts are readable");
    let counted = held.len();
    let held: HashMap<String, bool> = held
        .into_iter()
        .map(|artefact| (artefact.digest, artefact.is_released))
        .collect();
    assert_eq!(held.len(), counted, "each artefact is held once");
    held
}

async fn authority_of(registry: &Registry, repository: &str) -> Uuid {
    sqlx::query_scalar("SELECT coalesce(declared_by, id) FROM repository WHERE name = $1")
        .bind(repository)
        .fetch_one(&registry.pool())
        .await
        .expect("the repository is declared")
}

/// The digests held under the registry's own repository.
async fn held_there(registry: &Registry) -> Vec<String> {
    let authority = authority_of(registry, &registry.name).await;
    held(registry, Some(&[authority]))
        .await
        .into_keys()
        .collect()
}

async fn pushes(registry: &Registry, repository: &str, reference: &str, manifest: Vec<u8>) {
    registry.holding_blobs_of(repository, &manifest).await;
    let uri = format!("/v2/{repository}/manifests/{reference}");
    let pushed = registry
        .send(Method::PUT, &uri, &[("content-type", IMAGE)], manifest)
        .await;
    assert_eq!(pushed.status, StatusCode::CREATED);
}

/// Pushes an image of its own under `tag`, and answers its digest.
async fn pushed_under(registry: &Registry, tag: &str) -> String {
    let (manifest, digest) = registry.image_manifest().await;
    pushes(registry, &registry.name, tag, manifest).await;
    digest
}

#[tokio::test]
async fn an_artefact_no_repository_holds_any_more_is_not_held() {
    let registry = Registry::start().await;
    let (_, digest) = registry.pushed_manifest("1.0").await;
    assert!(held(&registry, None).await.contains_key(&digest));

    let uri = format!("/v2/{}/manifests/{digest}", registry.name);
    registry.send(Method::DELETE, &uri, &[], Vec::new()).await;

    assert!(!held(&registry, None).await.contains_key(&digest));
}

#[tokio::test]
async fn an_artefact_is_held_only_under_the_repositories_asked_about() {
    let registry = Registry::start().await;
    registry.pushed_manifest("1.0").await;

    assert!(held(&registry, Some(&[Uuid::now_v7()])).await.is_empty());
}

#[tokio::test]
async fn an_image_is_held_without_what_refers_to_it() {
    let registry = Registry::start().await;
    let (image, digest) = registry.pushed_manifest("1.0").await;
    registry
        .pushed_referrer(&image, &digest, "application/spdx+json")
        .await;

    assert_eq!(held_there(&registry).await, [digest]);
}

#[tokio::test]
async fn an_image_is_held_without_what_cosign_attaches_to_it_by_its_tag() {
    let registry = Registry::start().await;
    let (_, digest) = registry.pushed_manifest("1.0").await;
    let encoded = digest.replace(':', "-");
    pushed_under(&registry, &format!("{encoded}.sig")).await;
    pushed_under(&registry, &format!("{encoded}.att")).await;

    assert_eq!(held_there(&registry).await, [digest]);
}

#[tokio::test]
async fn an_image_tagged_as_the_signature_of_one_held_elsewhere_is_held() {
    let own = format!("held/{}", Uuid::now_v7().simple());
    let elsewhere = format!("{own}-elsewhere");
    let registry = Registry::declaring_all(&[own, elsewhere.clone()]).await;
    let (_, signed) = registry.pushed_manifest_into(&elsewhere, "1.0").await;

    let tag = format!("{}.sig", signed.replace(':', "-"));
    let image = pushed_under(&registry, &tag).await;

    assert_eq!(held_there(&registry).await, [image]);
}

#[tokio::test]
async fn an_artefact_attached_in_one_repository_is_still_held_by_another() {
    let own = format!("held/{}", Uuid::now_v7().simple());
    let other = format!("{own}-other");
    let registry = Registry::declaring_all(&[own.clone(), other.clone()]).await;
    let (_, digest) = registry.pushed_manifest("1.0").await;
    let (manifest, image) = registry.image_manifest().await;
    let tag = format!("{}.sig", digest.replace(':', "-"));
    pushes(&registry, &own, &tag, manifest.clone()).await;
    assert!(!held(&registry, None).await.contains_key(&image));

    pushes(&registry, &other, "1.0", manifest).await;

    assert!(held(&registry, None).await.contains_key(&image));
}

#[tokio::test]
async fn an_artefact_is_released_where_a_repository_asked_about_is_immutable() {
    let team = format!("held/{}", Uuid::now_v7().simple());
    let released = format!("{team}-released");
    let registry = Registry::declaring_all(&[team.clone(), format!("{released};immutable")]).await;
    let (manifest, digest) = registry.pushed_manifest("1.0").await;
    pushes(&registry, &released, "1.0", manifest).await;
    let by_the_team = authority_of(&registry, &team).await;

    let everywhere = held(&registry, None).await;
    let there = held(&registry, Some(&[by_the_team])).await;

    assert_eq!((everywhere[&digest], there[&digest]), (true, false));
}
