//! A remote repository keeps a multi-arch image's index as soon as it is asked for, and each image
//! it lists once somebody asks for that one.

use axum::http::{Method, StatusCode};
use vauban_registry::application::port::Manifests;

use crate::oci::{self, OCI_INDEX, Registry, Served};

/// An upstream's image for two platforms, under the tag `latest`, and a remote of it.
struct Mirrored {
    upstream: Served,
    mirror: Registry,
    amd64: String,
    arm64: String,
    index: String,
}

impl Mirrored {
    async fn start() -> Self {
        Self::ruled("").await
    }

    /// The same, the remote declared with these rules.
    async fn ruled(rules: &str) -> Self {
        let origin = Registry::start().await;
        let amd64 = origin.pushed_manifest("amd64").await;
        let arm64 = origin.pushed_manifest("arm64").await;
        let index = oci::image_index(&[(&amd64.0, &amd64.1), (&arm64.0, &arm64.1)]);
        let digest = oci::blob_digest(&index);
        let uri = format!("/v2/{}/manifests/latest", origin.name);
        origin
            .send(Method::PUT, &uri, &[("content-type", OCI_INDEX)], index)
            .await;
        let upstream = origin.serve().await;
        let name = format!("mirror/{}", uuid::Uuid::now_v7().simple());
        let url = upstream.repository_url(&origin.name);
        let mirror = Registry::declaring_all(&[format!("{name}={url}{rules}")]).await;
        Self {
            upstream,
            mirror,
            amd64: amd64.1,
            arm64: arm64.1,
            index: digest,
        }
    }

    async fn holds(&self, digest: &str) -> bool {
        let digest = digest.parse().expect("a digest");
        let repository = self.mirror.repository();
        let kept = self.mirror.manifests().kept(&repository, &digest).await;
        kept.expect("the manifests are readable").is_some()
    }
}

/// What refers to a manifest, and each of the three tags cosign 2 may have stored more under.
const ASKED_ABOUT_ATTACHMENTS: usize = 4;

#[tokio::test]
async fn is_answered_without_downloading_any_platform() {
    let mirrored = Mirrored::start().await;

    let response = mirrored.mirror.manifest(&mirrored.index).await;

    assert_eq!(
        (response.status, mirrored.upstream.requests()),
        (StatusCode::OK, 1 + ASKED_ABOUT_ATTACHMENTS)
    );
    assert!(mirrored.holds(&mirrored.index).await);
    assert!(!mirrored.holds(&mirrored.amd64).await);
    assert!(!mirrored.holds(&mirrored.arm64).await);
}

#[tokio::test]
async fn downloads_a_platform_once_it_is_asked_for_and_no_other() {
    let mirrored = Mirrored::start().await;
    mirrored.mirror.manifest("latest").await;

    let response = mirrored.mirror.manifest(&mirrored.arm64).await;

    assert_eq!(response.status, StatusCode::OK);
    assert!(mirrored.holds(&mirrored.arm64).await);
    assert!(!mirrored.holds(&mirrored.amd64).await);
}

#[tokio::test]
async fn answers_that_a_platform_is_not_held_yet_when_the_upstream_is_gone() {
    let mirrored = Mirrored::start().await;
    mirrored.mirror.manifest("latest").await;
    mirrored.upstream.stop();

    let response = mirrored.mirror.manifest(&mirrored.arm64).await;

    assert_eq!(response.status, StatusCode::BAD_GATEWAY);
    assert_eq!(
        response.json()["errors"][0]["message"],
        "this platform of the image is not held here yet, and the upstream registry could not be reached"
    );
}

#[tokio::test]
async fn serves_the_platforms_pulled_before_its_remote_was_retired_and_no_other() {
    let mirrored = Mirrored::start().await;
    mirrored.mirror.manifest("latest").await;
    mirrored.mirror.manifest(&mirrored.amd64).await;
    mirrored.mirror.retire().await;

    let pulled = mirrored.mirror.manifest(&mirrored.amd64).await;
    let never_pulled = mirrored.mirror.manifest(&mirrored.arm64).await;

    assert_eq!(
        (pulled.status, never_pulled.status),
        (StatusCode::OK, StatusCode::NOT_FOUND)
    );
}

#[tokio::test]
async fn keeps_a_platform_its_index_lists_however_late_it_was_asked_for() {
    let _turn = crate::retention::ONE_AT_A_TIME.lock().await;
    let mirrored = Mirrored::ruled(";keep-last=1").await;
    mirrored.mirror.manifest("latest").await;
    mirrored.mirror.manifest(&mirrored.amd64).await;
    mirrored.mirror.manifest(&mirrored.arm64).await;
    mirrored.mirror.backdate(&mirrored.amd64, 40).await;
    mirrored.mirror.backdate(&mirrored.index, -1).await;

    mirrored.mirror.apply_retention().await;

    assert!(mirrored.holds(&mirrored.amd64).await);
    assert!(mirrored.holds(&mirrored.arm64).await);
}

#[tokio::test]
async fn forgets_what_an_index_lists_once_it_is_deleted() {
    let mirrored = Mirrored::start().await;
    mirrored.mirror.manifest("latest").await;
    let arm64 = mirrored.arm64.parse().expect("a digest");
    let (manifests, repository) = (mirrored.mirror.manifests(), mirrored.mirror.repository());
    let before = manifests.lists(&repository, &arm64).await;

    mirrored.mirror.deleted_manifest(&mirrored.index).await;

    let after = manifests.lists(&repository, &arm64).await;
    assert_eq!(
        (before.expect("an answer"), after.expect("an answer")),
        (true, false)
    );
}
