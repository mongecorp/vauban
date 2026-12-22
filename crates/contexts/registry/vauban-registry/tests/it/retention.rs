//! Retention: `vauban maintain` expires what no rule keeps, and accounts for each one.

use crate::oci;

use axum::http::StatusCode;
use oci::{Accounted, Registry};
use tokio::sync::Mutex;

/// Retention runs over every repository, so these tests take turns rather than expire each
/// other's manifests.
pub static ONE_AT_A_TIME: Mutex<()> = Mutex::const_new(());

async fn retaining(rules: &str) -> Registry {
    let name = format!("retained/{}", uuid::Uuid::now_v7().simple());
    Registry::declaring_all(&[format!("{name};{rules}")]).await
}

/// What the trail heard about this registry's own repository.
fn expired_here(registry: &Registry) -> Vec<String> {
    registry
        .accounted()
        .into_iter()
        .filter_map(|accounted| match accounted {
            Accounted::ManifestExpired { repository, digest } if repository == registry.name => {
                Some(digest)
            }
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn expires_all_but_the_most_recently_pushed_manifests_it_keeps() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = retaining("keep-last=1").await;
    let (_, oldest) = registry.pushed_manifest("1").await;
    let (_, older) = registry.pushed_manifest("2").await;
    let (_, newest) = registry.pushed_manifest("3").await;
    registry.apply_retention().await;
    assert_eq!(
        registry.manifest(&oldest).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        registry.manifest(&older).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(registry.manifest(&newest).await.status, StatusCode::OK);
}

#[tokio::test]
async fn expires_what_was_pushed_before_the_days_it_keeps() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = retaining("keep-days=30").await;
    let (_, stale) = registry.pushed_manifest("old").await;
    registry.backdate(&stale, 40).await;
    let (_, fresh) = registry.pushed_manifest("new").await;
    registry.apply_retention().await;
    assert_eq!(
        registry.manifest(&stale).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(registry.manifest(&fresh).await.status, StatusCode::OK);
}

#[tokio::test]
async fn accounts_for_every_manifest_it_expires() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = retaining("keep-last=1").await;
    let (_, first) = registry.pushed_manifest("1").await;
    registry.pushed_manifest("2").await;
    registry.apply_retention().await;
    assert_eq!(expired_here(&registry), [first]);
}

#[tokio::test]
async fn leaves_a_repository_without_retention_untouched() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = Registry::start().await;
    let (_, digest) = registry.pushed_manifest("1").await;
    registry.backdate(&digest, 4000).await;
    registry.apply_retention().await;
    assert_eq!(registry.manifest(&digest).await.status, StatusCode::OK);
}

#[tokio::test]
async fn expires_nothing_from_a_retired_repository() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = retaining("keep-last=1").await;
    registry.pushed_manifest("1").await;
    registry.pushed_manifest("2").await;
    registry.retire().await;

    registry.apply_retention().await;

    assert_eq!(expired_here(&registry), Vec::<String>::new());
}
