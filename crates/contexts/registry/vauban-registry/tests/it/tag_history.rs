//! A tag's history: every manifest it pointed at, oldest first.

use crate::oci;

use oci::Registry;
use vauban_identity_contract::PrincipalId;
use vauban_registry::application::port::Manifests;
use vauban_registry::domain::TagName;

fn tag(name: &str) -> TagName {
    name.parse().expect("a valid tag")
}

#[tokio::test]
async fn remembers_every_manifest_a_tag_pointed_at() {
    let registry = Registry::start().await;
    let (_, first) = registry.pushed_manifest("v1").await;
    let (_, second) = registry.pushed_manifest("v1").await;
    let history = registry
        .manifests()
        .tag_history(&registry.repository(), &tag("v1"))
        .await
        .unwrap();
    let digests: Vec<String> = history
        .iter()
        .map(|moved| moved.digest.to_string())
        .collect();
    assert_eq!(digests, vec![first, second]);
    assert!(history[0].moved_at <= history[1].moved_at);
}

#[tokio::test]
async fn keeps_each_tags_history_apart() {
    let registry = Registry::start().await;
    registry.pushed_manifest("v1").await;
    let (_, latest) = registry.pushed_manifest("latest").await;
    let history = registry
        .manifests()
        .tag_history(&registry.repository(), &tag("latest"))
        .await
        .unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].digest.to_string(), latest);
}

#[tokio::test]
async fn a_tag_never_pushed_has_no_history() {
    let registry = Registry::start().await;
    let history = registry
        .manifests()
        .tag_history(&registry.repository(), &tag("never"))
        .await
        .unwrap();
    assert!(history.is_empty());
}

#[tokio::test]
async fn remembers_who_moved_a_tag_each_time() {
    let registry = Registry::start().await;
    let (first, second) = (
        registry.holder(&[], &[]).await,
        registry.holder(&[], &[]).await,
    );
    registry
        .pushed_manifest_as(&first, &registry.name, "v1")
        .await;
    registry
        .pushed_manifest_as(&second, &registry.name, "v1")
        .await;

    let history = registry
        .manifests()
        .tag_history(&registry.repository(), &tag("v1"))
        .await
        .unwrap();

    let movers: Vec<_> = history.iter().map(|moved| moved.moved_by).collect();
    assert_eq!(
        movers,
        [
            Some(registry.principal_of(&first)),
            Some(registry.principal_of(&second))
        ]
    );
}

#[tokio::test]
async fn a_tag_moved_by_a_pull_through_was_moved_by_vauban_itself() {
    let upstream = Registry::start().await;
    upstream.pushed_manifest("v1").await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    mirror.manifest("v1").await;

    let history = mirror
        .manifests()
        .tag_history(&mirror.repository(), &tag("v1"))
        .await
        .unwrap();

    assert_eq!(history[0].moved_by, Some(PrincipalId::SYSTEM));
}
