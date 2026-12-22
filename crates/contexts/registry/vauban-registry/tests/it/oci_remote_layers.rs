//! The layers of an image pulled through are downloaded several at a time, and once however many
//! pulls want them.

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use vauban_registry::application::port::Manifests;

use crate::oci::{HeldBack, Registry};

const LAYERS: usize = 5;
/// Its layers and its config.
const BLOBS: usize = LAYERS + 1;
/// Long enough for a download that may start to have started.
const A_WHILE: Duration = Duration::from_millis(300);

/// An upstream whose image `v1` has five layers, holding its blobs back, and a remote of it that
/// downloads a few at once.
struct Mirrored {
    held_back: HeldBack,
    mirror: Arc<Registry>,
    digest: String,
    layers: Vec<String>,
    origin: Registry,
}

impl Mirrored {
    async fn downloading_at_most(at_once: usize) -> Self {
        let origin = Registry::start().await;
        let (digest, layers) = origin.pushed_image_of(LAYERS, "v1").await;
        let (upstream, held_back) = origin.serve_holding_blobs_back().await;
        let url = upstream.repository_url(&origin.name);
        let mirror = Registry::mirroring_at_most(&url, at_once).await;
        held_back.hold();
        Self {
            held_back,
            mirror: Arc::new(mirror),
            digest,
            layers,
            origin,
        }
    }

    fn pulled(&self) -> tokio::task::JoinHandle<StatusCode> {
        let mirror = Arc::clone(&self.mirror);
        tokio::spawn(async move { mirror.manifest("v1").await.status })
    }

    async fn holds_the_image(&self) -> bool {
        let digest = self.digest.parse().expect("a digest");
        let repository = self.mirror.repository();
        let kept = self.mirror.manifests().kept(&repository, &digest).await;
        kept.expect("the manifests are readable").is_some()
    }
}

#[tokio::test]
async fn are_downloaded_several_at_a_time_and_no_more_than_the_limit() {
    let mirrored = Mirrored::downloading_at_most(3).await;

    let pull = mirrored.pulled();
    mirrored.held_back.holds(3).await;
    tokio::time::sleep(A_WHILE).await;
    let at_once = mirrored.held_back.asked();
    mirrored.held_back.release();

    assert_eq!(at_once, 3);
    assert_eq!(pull.await.expect("a pull"), StatusCode::OK);
}

#[tokio::test]
async fn are_downloaded_once_for_two_pulls_at_the_same_time() {
    let mirrored = Mirrored::downloading_at_most(BLOBS).await;

    let pulls = [mirrored.pulled(), mirrored.pulled()];
    mirrored.held_back.holds(BLOBS).await;
    tokio::time::sleep(A_WHILE).await;
    mirrored.held_back.release();

    for pull in pulls {
        assert_eq!(pull.await.expect("a pull"), StatusCode::OK);
    }
    assert_eq!(mirrored.held_back.asked(), BLOBS);
}

#[tokio::test]
async fn go_on_being_downloaded_for_a_client_that_left() {
    let mirrored = Mirrored::downloading_at_most(BLOBS).await;

    let pull = mirrored.pulled();
    mirrored.held_back.holds(BLOBS).await;
    pull.abort();
    mirrored.held_back.release();
    tokio::time::sleep(A_WHILE).await;
    let before = mirrored.held_back.asked();
    let again = mirrored.pulled().await.expect("a pull");

    assert_eq!(again, StatusCode::OK);
    assert_eq!(mirrored.held_back.asked(), before);
}

#[tokio::test]
async fn keep_the_image_out_when_one_cannot_be_had() {
    let mirrored = Mirrored::downloading_at_most(2).await;
    mirrored.held_back.release();
    mirrored.origin.lost_blob(&mirrored.layers[3]).await;

    let status = mirrored.pulled().await.expect("a pull");

    assert_ne!(status, StatusCode::OK);
    assert!(!mirrored.holds_the_image().await);
}

#[tokio::test]
async fn come_from_another_upstream_while_a_slow_one_uses_every_place() {
    let slow = Registry::start().await;
    slow.pushed_image_of(LAYERS, "v1").await;
    let (slow_upstream, held_back) = slow.serve_holding_blobs_back().await;
    let fast = Registry::start().await;
    fast.pushed_image_of(LAYERS, "v1").await;
    let fast_upstream = fast.serve().await;
    let id = uuid::Uuid::now_v7().simple();
    let of_the_fast = format!("fast/{id}");
    let mirror = Registry::declaring_at_most(
        &[
            format!("slow/{id}={}", slow_upstream.repository_url(&slow.name)),
            format!("{of_the_fast}={}", fast_upstream.repository_url(&fast.name)),
        ],
        3,
    )
    .await;
    let mirror = Arc::new(mirror);
    held_back.hold();
    let waiting = tokio::spawn({
        let mirror = Arc::clone(&mirror);
        async move { mirror.manifest("v1").await.status }
    });
    held_back.holds(3).await;

    let pulled = mirror.manifest_in(&of_the_fast, "v1");
    let pulled = tokio::time::timeout(Duration::from_secs(10), pulled).await;

    held_back.release();
    assert_eq!(pulled.expect("it starts at once").status, StatusCode::OK);
    assert_eq!(waiting.await.expect("a pull"), StatusCode::OK);
}
