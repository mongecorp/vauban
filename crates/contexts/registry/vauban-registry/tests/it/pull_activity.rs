//! Pulls are held in memory and written to the database in batches, so a pull never waits on it.

use crate::oci;

use axum::http::Method;
use oci::Registry;
use time::{Duration, OffsetDateTime};
use vauban_registry::contract::ArtefactActivity;
use vauban_storage::contract::Digest;

fn digest(text: &str) -> Digest {
    text.parse().expect("a digest")
}

#[tokio::test]
async fn a_pull_is_held_in_memory_and_writes_nothing() {
    let registry = Registry::start().await;
    let (_, digest) = registry.pushed_manifest("v1").await;

    registry.manifest("v1").await;

    assert_eq!(
        registry.pulled(),
        vec![(registry.name.clone(), digest.clone())]
    );
    assert_eq!(registry.last_pulled(&registry.name, &digest).await, None);
}

#[tokio::test]
async fn a_head_is_no_pull() {
    let registry = Registry::start().await;
    registry.pushed_manifest("v1").await;

    registry
        .send(
            Method::HEAD,
            &format!("/v2/{}/manifests/v1", registry.name),
            &[],
            Vec::new(),
        )
        .await;

    assert_eq!(registry.pulled(), Vec::new());
}

#[tokio::test]
async fn a_pull_through_a_virtual_repository_is_held_for_the_member_that_holds_it() {
    let prefix = format!("group{}", uuid::Uuid::now_v7().simple());
    let member = format!("{prefix}/team/app");
    let registry =
        Registry::declaring_all(&[format!("{prefix}/all=[{prefix}/team]"), member.clone()]).await;
    let (_, digest) = registry.pushed_manifest_into(&member, "v1").await;

    registry
        .send(
            Method::GET,
            &format!("/v2/{prefix}/all/app/manifests/v1"),
            &[],
            Vec::new(),
        )
        .await;

    assert_eq!(registry.pulled(), vec![(member, digest)]);
}

#[tokio::test]
async fn a_flush_writes_each_pulled_manifest_once() {
    let registry = Registry::start().await;
    let (_, digest) = registry.pushed_manifest("v1").await;
    registry.manifest("v1").await;
    registry.manifest("v1").await;

    registry.flush_pulls().await;

    assert!(
        registry
            .last_pulled(&registry.name, &digest)
            .await
            .is_some()
    );
    assert_eq!(registry.pulled(), Vec::new());
}

#[tokio::test]
async fn a_second_flush_within_the_hour_writes_nothing() {
    let registry = Registry::start().await;
    let (_, digest) = registry.pushed_manifest("v1").await;
    registry.manifest("v1").await;
    registry.flush_pulls().await;
    let first = registry.last_pulled(&registry.name, &digest).await;

    registry.manifest("v1").await;
    registry.flush_pulls().await;

    assert_eq!(registry.last_pulled(&registry.name, &digest).await, first);
}

#[tokio::test]
async fn the_activity_names_the_manifests_pulled_since_a_moment() {
    let registry = Registry::start().await;
    let (_, pulled) = registry.pushed_manifest("v1").await;
    let (_, idle) = registry.pushed_manifest("v2").await;
    registry.manifest("v1").await;
    registry.flush_pulls().await;

    let since = OffsetDateTime::now_utc() - Duration::days(7);
    let digests = [digest(&pulled), digest(&idle)];
    let answered = registry
        .activity()
        .pulled_since(&registry.name, &digests, since)
        .await
        .expect("the activity is readable");

    assert_eq!(answered, vec![digest(&pulled)]);
}

#[tokio::test]
async fn stopping_flushes_what_was_held() {
    let registry = Registry::start().await;
    let (_, digest) = registry.pushed_manifest("v1").await;
    registry.manifest("v1").await;

    registry.keep_flushing_until_stopped().await;

    assert!(
        registry
            .last_pulled(&registry.name, &digest)
            .await
            .is_some()
    );
}
