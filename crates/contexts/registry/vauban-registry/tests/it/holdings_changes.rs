//! What the registry publishes when the artefacts a repository holds change.

use crate::oci::{AskedGate, Registry};

use axum::http::Method;
use vauban_policy_contract::PromotionDecision;

#[tokio::test]
async fn pushing_a_manifest_publishes_that_its_holdings_changed() {
    let registry = Registry::start().await;
    let (_, digest) = registry.pushed_manifest("v1").await;
    assert_eq!(registry.published_holdings_changes(&digest).await, 1);
}

#[tokio::test]
async fn pushing_a_manifest_the_repository_already_holds_publishes_no_change() {
    let registry = Registry::start().await;
    let (_, digest) = registry.pushed_manifest("v1").await;
    registry.pushed_manifest("v1").await;
    assert_eq!(registry.published_holdings_changes(&digest).await, 1);
}

#[tokio::test]
async fn deleting_a_manifest_publishes_that_its_holdings_changed() {
    let registry = Registry::start().await;
    let (_, digest) = registry.pushed_manifest("v1").await;
    let uri = format!("/v2/{}/manifests/{digest}", registry.name);
    registry.send(Method::DELETE, &uri, &[], Vec::new()).await;
    assert_eq!(registry.published_holdings_changes(&digest).await, 2);
}

#[tokio::test]
async fn promoting_an_artefact_publishes_that_its_holdings_changed() {
    let id = uuid::Uuid::now_v7().simple();
    let target = format!("releases/{id}");
    let registry = Registry::declaring_all(&[format!("built/{id}"), target.clone()])
        .await
        .promoting(AskedGate::deciding(PromotionDecision::Promote));
    let (_, digest) = registry.pushed_manifest("1.0").await;
    registry.promote(&target, &digest, "1.0", None).await;
    assert_eq!(registry.published_holdings_changes(&digest).await, 2);
}
