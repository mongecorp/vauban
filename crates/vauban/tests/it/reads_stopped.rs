//! A read behind a screen that takes too long is stopped; what a client pulls keeps the time it
//! needs. A read is made to last by a table another transaction holds.

use std::time::{Duration, Instant};

use sqlx::PgPool;

use crate::served_registry::ServedRegistry;
use crate::signed_on_its_index::{APP, IMAGE, image};

/// Longer than a screen's read may take.
const HELD_FOR: Duration = Duration::from_secs(36);

/// Keeps every read of the manifests waiting for [`HELD_FOR`].
async fn manifests_held(registry: &ServedRegistry) -> tokio::task::JoinHandle<()> {
    let pool = PgPool::connect(&registry.database.migration_url())
        .await
        .expect("the migration role connects");
    let mut holding = pool.begin().await.expect("a transaction opens");
    sqlx::query("LOCK TABLE manifest IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *holding)
        .await
        .expect("the manifests are held");
    tokio::spawn(async move {
        tokio::time::sleep(HELD_FOR).await;
        holding.rollback().await.expect("the manifests are freed");
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_screen_s_read_that_takes_too_long_is_stopped_and_the_next_one_served() {
    let registry = ServedRegistry::holding(&[APP]).await;
    image(&registry, APP);
    let held = manifests_held(&registry).await;
    let asked = Instant::now();

    let stopped = tokio::task::block_in_place(|| registry.reads_signed_in("/api/artefacts"));
    let took = asked.elapsed();
    held.await.expect("the manifests are freed");
    let next = tokio::task::block_in_place(|| registry.reads_signed_in("/api/artefacts"));

    assert_eq!(
        (stopped.status, stopped.json()["type"].as_str()),
        (503, Some("urn:vauban:problem:read-stopped")),
        "{}",
        stopped.body
    );
    assert!(took < HELD_FOR, "stopped after {took:?}");
    assert_eq!(next.status, 200, "{}", next.body);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pull_that_waits_longer_than_a_screen_may_is_served() {
    let registry = ServedRegistry::holding(&[APP]).await;
    let image = image(&registry, APP);
    let held = manifests_held(&registry).await;
    let asked = Instant::now();

    let path = format!("/v2/{APP}/manifests/{image}");
    let answer = tokio::task::block_in_place(|| registry.asks("GET", &path, IMAGE, b""));

    let took = asked.elapsed();
    held.await.expect("the manifests are freed");
    assert_eq!(answer.status, 200, "{}", answer.body);
    assert!(took > Duration::from_secs(31), "served after {took:?}");
}
