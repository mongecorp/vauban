//! How many artefacts the registry holds, and which it no longer holds: read by another context
//! through the registry's contract.

use crate::oci::Registry;

use axum::http::Method;
use vauban_registry::contract::HeldArtefacts;

async fn held(registry: &Registry) -> u64 {
    registry
        .holdings()
        .held_artefacts()
        .await
        .expect("the held artefacts are readable")
}

async fn unheld(registry: &Registry) -> Vec<String> {
    registry
        .holdings()
        .unheld()
        .await
        .expect("the unheld artefacts are readable")
}

#[tokio::test]
async fn a_pushed_artefact_is_held() {
    let registry = Registry::start().await;
    let before = held(&registry).await;

    registry.pushed_manifest("1.0").await;

    let after = held(&registry).await;
    assert!(after > before, "{after} after, {before} before");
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
