//! Promoting a multi-arch image out of a remote repository first fetches the images it lists and
//! the repository does not hold.

use std::time::Duration;

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};
use vauban_policy_contract::PromotionDecision;
use vauban_registry::application::port::Manifests;

use crate::oci::{self, AskedGate, HeldBack, OCI_INDEX, Registry, Response, Served};

const PATIENCE: Duration = Duration::from_secs(20);

/// An upstream's multi-arch image, pulled through a remote, and the repository to promote it into.
struct Mirrored {
    origin: Registry,
    upstream: Served,
    /// Holds back whoever asks the upstream for the second image.
    held_back: HeldBack,
    mirror: Registry,
    target: String,
    gate: AskedGate,
    images: [String; 2],
    index: String,
}

impl Mirrored {
    /// Pulled with all it lists but the images at `unasked`.
    async fn holding_all_but(unasked: &[usize], patience: Duration) -> Self {
        let origin = Registry::start().await;
        let (one, two) = (
            origin.pushed_manifest("one").await,
            origin.pushed_manifest("two").await,
        );
        let index = oci::image_index(&[(&one.0, &one.1), (&two.0, &two.1)]);
        let uri = format!("/v2/{}/manifests/latest", origin.name);
        let index_digest = oci::blob_digest(&index);
        origin
            .send(Method::PUT, &uri, &[("content-type", OCI_INDEX)], index)
            .await;
        let (upstream, held_back) = origin.serve_holding_back(&two.1).await;
        let id = uuid::Uuid::now_v7().simple();
        let target = format!("releases/{id}");
        let remote = format!("mirror/{id}={}", upstream.repository_url(&origin.name));
        let gate = AskedGate::deciding(PromotionDecision::Promote);
        let mirror = Registry::declaring_all(&[remote, target.clone()])
            .await
            .promoting_within(gate.clone(), patience);
        let pulled = mirror.manifest(&index_digest).await;
        assert_eq!(pulled.status, StatusCode::OK);
        let images = [one.1, two.1];
        for (place, image) in images.iter().enumerate() {
            if !unasked.contains(&place) {
                assert_eq!(mirror.manifest(image).await.status, StatusCode::OK);
            }
        }
        Self {
            origin,
            upstream,
            held_back,
            mirror,
            target,
            gate,
            images,
            index: index_digest,
        }
    }

    async fn promoted(&self) -> Response {
        self.mirror
            .promote(&self.target, &self.index, "1.4.2", None)
            .await
    }

    async fn is_held_in(&self, repository: &str, digest: &str) -> bool {
        let digest = digest.parse().expect("a digest");
        let repository = repository.parse().expect("a repository name");
        let kept = self.mirror.manifests().kept(&repository, &digest).await;
        kept.expect("the manifests are readable").is_some()
    }

    /// Whether anything of the image is in the repository it is promoted into.
    async fn has_entered_the_target(&self) -> bool {
        for digest in self.images.iter().chain([&self.index]) {
            if self.is_held_in(&self.target, digest).await {
                return true;
            }
        }
        false
    }

    fn named(&self, image: usize) -> Value {
        json!({ "digest": self.images[image], "platform": "linux/amd64" })
    }
}

/// The status, why, and the images said to be missing.
fn told(response: &Response) -> (StatusCode, Value, Value) {
    let body = response.json();
    (
        response.status,
        body["reason"].clone(),
        body["missing"].clone(),
    )
}

#[tokio::test]
async fn fetches_the_image_not_held_and_judges_it_like_any_other() {
    let mirrored = Mirrored::holding_all_but(&[1], PATIENCE).await;

    let response = mirrored.promoted().await;

    let asked = mirrored.gate.asked().into_iter();
    let judged: Vec<String> = asked.map(|(_, _, digest)| digest).collect();
    assert_eq!(response.status, StatusCode::CREATED);
    assert_eq!(judged, mirrored.images);
    assert!(
        mirrored
            .is_held_in(&mirrored.target, &mirrored.images[1])
            .await
    );
}

#[tokio::test]
async fn fetches_the_images_of_an_index_it_lists_too() {
    let mirrored = Mirrored::holding_all_but(&[0, 1], PATIENCE).await;
    let origin = &mirrored.origin;
    let inner = origin.manifest(&mirrored.index).await.body;
    let outer = oci::image_index(&[(&inner, &mirrored.index)]);
    let uri = format!("/v2/{}/manifests/nested", origin.name);
    origin
        .send(Method::PUT, &uri, &[("content-type", OCI_INDEX)], outer)
        .await;
    mirrored.mirror.deleted_manifest(&mirrored.index).await;
    let pulled = mirrored.mirror.manifest("nested").await;
    let outer = oci::blob_digest(&pulled.body);

    let response = mirrored
        .mirror
        .promote(&mirrored.target, &outer, "1.4.2", None)
        .await;

    assert_eq!(response.status, StatusCode::CREATED);
    for digest in mirrored.images.iter().chain([&mirrored.index, &outer]) {
        assert!(mirrored.is_held_in(&mirrored.target, digest).await);
    }
}

#[tokio::test]
async fn asks_the_upstream_nothing_when_every_image_is_held() {
    let mirrored = Mirrored::holding_all_but(&[], PATIENCE).await;
    let before = mirrored.upstream.requests();

    let response = mirrored.promoted().await;

    assert_eq!(
        (response.status, mirrored.upstream.requests() - before),
        (StatusCode::CREATED, 0)
    );
}

#[tokio::test]
async fn is_refused_naming_every_image_the_upstream_cannot_give() {
    let mut mirrored = Mirrored::holding_all_but(&[0, 1], PATIENCE).await;
    let gone = std::mem::replace(
        &mut mirrored.upstream,
        Registry::start().await.serve().await,
    );
    gone.stop();

    let response = mirrored.promoted().await;

    assert_eq!(
        told(&response),
        (
            StatusCode::FORBIDDEN,
            json!("could-not-be-fetched"),
            json!([mirrored.named(0), mirrored.named(1)])
        )
    );
    assert_eq!(
        response.json()["detail"],
        "Images it lists could not be fetched from its upstream, so it is not promoted."
    );
    assert!(!mirrored.has_entered_the_target().await);
}

#[tokio::test]
async fn is_refused_naming_only_the_image_the_upstream_no_longer_holds() {
    let mirrored = Mirrored::holding_all_but(&[0, 1], PATIENCE).await;
    mirrored.origin.deleted_manifest(&mirrored.images[1]).await;

    let response = mirrored.promoted().await;

    assert_eq!(told(&response).2, json!([mirrored.named(1)]));
    assert!(!mirrored.has_entered_the_target().await);
}

#[tokio::test]
async fn says_what_is_being_fetched_when_that_takes_longer_than_it_waits() {
    let mirrored = Mirrored::holding_all_but(&[1], Duration::ZERO).await;
    mirrored.held_back.hold();

    let response = mirrored.promoted().await;

    assert_eq!(
        told(&response),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            json!("being-fetched"),
            json!([mirrored.named(1)])
        )
    );
    assert_eq!(
        response.json()["detail"],
        "An image it lists is still being fetched from its upstream, so it is not promoted yet. Try again in a moment."
    );
    assert!(response.header("retry-after").is_some());
}

#[tokio::test]
async fn joins_the_fetch_an_earlier_promotion_started() {
    let mirrored = Mirrored::holding_all_but(&[1], PATIENCE).await;
    mirrored.held_back.hold();

    let (first, second, ()) = tokio::join!(mirrored.promoted(), mirrored.promoted(), async {
        mirrored.held_back.holds_one().await;
        mirrored.held_back.release();
    });

    assert_eq!(
        (first.status, second.status, mirrored.held_back.asked()),
        (StatusCode::CREATED, StatusCode::CREATED, 1)
    );
}

#[tokio::test]
async fn goes_on_fetching_for_a_client_that_left_so_a_retry_is_promoted() {
    let mirrored = Mirrored::holding_all_but(&[1], PATIENCE).await;
    mirrored.held_back.hold();
    tokio::select! {
        _ = mirrored.promoted() => panic!("nothing was fetched yet"),
        () = mirrored.held_back.holds_one() => {}
    }

    let (retried, ()) = tokio::join!(mirrored.promoted(), async {
        mirrored.held_back.release();
    });

    assert_eq!(
        (retried.status, mirrored.held_back.asked()),
        (StatusCode::CREATED, 1)
    );
}
