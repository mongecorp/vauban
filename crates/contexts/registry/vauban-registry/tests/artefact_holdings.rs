//! Which repositories hold an artefact, and whether each holds it as released: read by another
//! context through the registry's contract (D-37).

mod oci;

use axum::http::{Method, StatusCode};
use oci::{OCI_MANIFEST, Registry};
use vauban_registry::contract::{ArtefactHoldings, Holding};
use vauban_storage::contract::Digest;

fn digest(text: &str) -> Digest {
    text.parse().expect("a digest")
}

async fn pushed_again(registry: &Registry, repository: &str, manifest: Vec<u8>) {
    let uri = format!("/v2/{repository}/manifests/1.0");
    let response = registry
        .send(
            Method::PUT,
            &uri,
            &[("content-type", OCI_MANIFEST)],
            manifest,
        )
        .await;
    assert_eq!(response.status, StatusCode::CREATED);
}

async fn holdings(registry: &Registry, digests: &[Digest]) -> Vec<(Digest, String, bool)> {
    registry
        .holdings()
        .held(digests)
        .await
        .expect("the holdings are readable")
        .into_iter()
        .map(|holding: Holding| (holding.digest, holding.repository, holding.is_released))
        .collect()
}

#[tokio::test]
async fn an_artefact_is_held_by_each_repository_that_holds_it() {
    let name = format!("holdings/{}", uuid::Uuid::now_v7().simple());
    let other = format!("{name}-other");
    let registry = Registry::declaring_all(&[name.clone(), other.clone()]).await;
    let (manifest, pushed) = registry.pushed_manifest("1.0").await;
    pushed_again(&registry, &other, manifest).await;
    assert_eq!(
        holdings(&registry, &[digest(&pushed)]).await,
        [
            (digest(&pushed), name, false),
            (digest(&pushed), other, false)
        ]
    );
}

#[tokio::test]
async fn a_repository_declared_immutable_holds_its_artefacts_as_released() {
    let name = format!("holdings/{}", uuid::Uuid::now_v7().simple());
    let registry = Registry::declaring_all(&[format!("{name};immutable")]).await;
    let (_, pushed) = registry.pushed_manifest("1.0").await;
    assert_eq!(
        holdings(&registry, &[digest(&pushed)]).await,
        [(digest(&pushed), name, true)]
    );
}

#[tokio::test]
async fn a_holding_names_the_repository_by_its_identifier_too() {
    let registry = Registry::start().await;
    let (_, pushed) = registry.pushed_manifest("1.0").await;
    let held = registry
        .holdings()
        .held(&[digest(&pushed)])
        .await
        .expect("the holdings are readable");
    let kept = registry
        .kept(&registry.name)
        .await
        .expect("a declared repository");
    assert_eq!(held[0].repository_id, kept.id().as_uuid());
}

#[tokio::test]
async fn an_artefact_no_repository_holds_has_no_holding() {
    let registry = Registry::start().await;
    let unheld = digest(&format!("sha256:{}", "0".repeat(64)));
    assert_eq!(holdings(&registry, &[unheld]).await, []);
}
