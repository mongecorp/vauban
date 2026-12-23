//! An image a remote repository fetches again, after it was removed from it, is as old as it was;
//! one pushed again to a local repository is as old as its last push.

use axum::http::{Method, StatusCode};
use time::OffsetDateTime;
use vauban_registry::application::port::{Manifests, Placements, RemovedFetches};
use vauban_registry::contract::ArtefactHoldings;
use vauban_registry::infrastructure::postgres::{PostgresManifests, PostgresPlacements};

use crate::oci::{Registry, Served};

const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";

/// A remote repository that fetched an image 40 days ago, its upstream, and the image's digest.
async fn fetched_40_days_ago() -> (Registry, Served, String) {
    let upstream = Registry::start().await;
    let (_, digest) = upstream.pushed_manifest("v1").await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    mirror.manifest("v1").await;
    mirror.backdate(&digest, 40).await;
    (mirror, served, digest)
}

/// How old, in days, policy counts the image in the repository to be.
async fn age(registry: &Registry, digest: &str) -> i64 {
    let held = registry
        .holdings()
        .held(&[digest.parse().expect("a digest")])
        .await
        .expect("the holdings are readable");
    let holding = held
        .iter()
        .find(|holding| holding.repository == registry.name)
        .expect("the repository holds the image");
    days_since(holding.pushed_at)
}

fn days_since(moment: OffsetDateTime) -> i64 {
    (OffsetDateTime::now_utc() - moment).whole_days()
}

#[tokio::test]
async fn an_image_a_remote_fetches_again_is_as_old_as_when_it_first_fetched_it() {
    let (mirror, _served, digest) = fetched_40_days_ago().await;

    mirror.deleted_manifest(&digest).await;
    mirror.manifest("v1").await;

    assert_eq!(age(&mirror, &digest).await, 40);
}

#[tokio::test]
async fn an_image_a_remote_fetches_a_third_time_is_as_old_as_when_it_first_fetched_it() {
    let (mirror, _served, digest) = fetched_40_days_ago().await;

    mirror.deleted_manifest(&digest).await;
    mirror.manifest("v1").await;
    mirror.deleted_manifest(&digest).await;
    mirror.manifest("v1").await;

    assert_eq!(age(&mirror, &digest).await, 40);
}

#[tokio::test]
async fn an_image_fetched_again_is_received_anew_and_as_old_as_before() {
    let (mirror, _served, digest) = fetched_40_days_ago().await;

    mirror.deleted_manifest(&digest).await;
    mirror.manifest("v1").await;

    let placed = PostgresPlacements::new(mirror.pool())
        .of(&digest.parse().expect("a digest"))
        .await
        .expect("the placements are readable");
    let ages: Vec<_> = placed
        .iter()
        .filter(|placement| placement.repository == mirror.name)
        .map(|placement| {
            (
                days_since(placement.pushed_at),
                days_since(placement.aged_from),
            )
        })
        .collect();
    assert_eq!(ages, [(0, 40)]);
}

#[tokio::test]
async fn a_pull_of_an_image_fetched_again_is_judged_by_its_first_fetch() {
    let (mirror, _served, digest) = fetched_40_days_ago().await;

    mirror.deleted_manifest(&digest).await;
    mirror.manifest("v1").await;

    let name = mirror.name.parse().expect("a repository name");
    let kept = PostgresManifests::new(mirror.pool())
        .kept(&name, &digest.parse().expect("a digest"))
        .await
        .expect("the manifests are readable")
        .expect("the repository holds the image");
    assert_eq!(days_since(kept.aged_from), 40);
}

#[tokio::test]
async fn an_image_pushed_again_to_a_local_repository_is_as_old_as_its_last_push() {
    let registry = Registry::start().await;
    let (manifest, digest) = registry.pushed_manifest("v1").await;
    registry.backdate(&digest, 40).await;

    registry.deleted_manifest(&digest).await;
    let uri = format!("/v2/{}/manifests/v1", registry.name);
    let headers = [("content-type", OCI_MANIFEST)];
    let pushed = registry.send(Method::PUT, &uri, &headers, manifest).await;
    assert_eq!(pushed.status, StatusCode::CREATED);

    assert_eq!(age(&registry, &digest).await, 0);
}

#[tokio::test]
async fn an_image_fetched_again_once_its_removal_is_forgotten_starts_its_age_anew() {
    let (mirror, _served, digest) = fetched_40_days_ago().await;
    mirror.deleted_manifest(&digest).await;
    sqlx::query("UPDATE removed_fetch SET removed_at = '2020-01-02' WHERE digest = $1")
        .bind(&digest)
        .execute(&mirror.pool())
        .await
        .expect("the removal is backdated");

    PostgresManifests::new(mirror.pool())
        .forget_removed_before(time::macros::datetime!(2020-01-03 00:00 UTC))
        .await
        .expect("old removals are forgotten");
    mirror.manifest("v1").await;

    assert_eq!(age(&mirror, &digest).await, 0);
}

#[tokio::test]
async fn an_image_whose_removal_is_not_old_enough_to_forget_keeps_its_age() {
    let (mirror, _served, digest) = fetched_40_days_ago().await;
    mirror.deleted_manifest(&digest).await;

    PostgresManifests::new(mirror.pool())
        .forget_removed_before(time::macros::datetime!(2020-01-01 00:00 UTC))
        .await
        .expect("old removals are forgotten");
    mirror.manifest("v1").await;

    assert_eq!(age(&mirror, &digest).await, 40);
}
