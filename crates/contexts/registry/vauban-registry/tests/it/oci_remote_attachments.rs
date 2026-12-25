//! What is attached to an image comes with it when a remote repository fetches it.

use std::time::{Duration, Instant};

use axum::http::StatusCode;
use vauban_registry::application::port::Manifests;
use vauban_registry::contract::{ArtefactAttachments, MOST_ATTACHMENTS};

use crate::oci::{self, Registry};

const SIGNATURE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";

fn cosign_tag(digest: &str, kind: &str) -> String {
    format!("{}.{kind}", digest.replace(':', "-"))
}

fn is_about_attachments(path: &str) -> bool {
    path.contains("/referrers/") || path.contains("/manifests/sha256-")
}

/// Whether the upstream of `mirror` is still to be asked what is attached to `digest`.
async fn is_still_to_ask(mirror: &Registry, digest: &str) -> bool {
    let repository = mirror.kept(&mirror.name).await.expect("a remote");
    let digest = digest.parse().expect("a digest");
    mirror
        .placements()
        .are_to_ask(&digest, repository.authority().as_uuid())
        .await
        .expect("the placements answer")
}

async fn is_held(mirror: &Registry, digest: &str) -> bool {
    let digest = digest.parse().expect("a digest");
    let kept = mirror.manifests().kept(&mirror.repository(), &digest).await;
    kept.expect("the manifests are readable").is_some()
}

#[tokio::test]
async fn fetches_the_referrers_of_an_image_with_it() {
    let upstream = Registry::start().await;
    let (image, digest) = upstream.pushed_manifest("v1").await;
    let (_, signature) = upstream.pushed_referrer(&image, &digest, SIGNATURE).await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    mirror.manifest("v1").await;
    served.stop();
    let referrers = mirror.referrers(&digest, "").await.json();
    assert_eq!(referrers["manifests"][0]["digest"], signature);
}

#[tokio::test]
async fn keeps_every_layer_of_a_referrer_it_fetched() {
    let upstream = Registry::start().await;
    let (image, digest) = upstream.pushed_manifest("v1").await;
    upstream.pushed_referrer(&image, &digest, SIGNATURE).await;
    let layer = upstream.empty_config().await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    mirror.manifest("v1").await;
    assert!(mirror.holds_blob(&layer).await);
}

#[tokio::test]
async fn fetches_what_cosign_2_stored_under_the_tags_of_an_image() {
    let upstream = Registry::start().await;
    let (_, digest) = upstream.pushed_manifest("v1").await;
    let mut stored = Vec::new();
    for kind in ["sig", "att", "sbom"] {
        let tag = cosign_tag(&digest, kind);
        stored.push((tag.clone(), upstream.pushed_manifest(&tag).await.0));
    }
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    mirror.manifest("v1").await;
    served.stop();
    for (tag, manifest) in stored {
        assert_eq!(mirror.manifest(&tag).await.body, manifest, "{tag}");
    }
}

#[tokio::test]
async fn reads_the_fallback_tag_of_an_upstream_without_the_referrers_api() {
    let upstream = Registry::start().await;
    let (image, digest) = upstream.pushed_manifest("v1").await;
    let (signature, signature_digest) = upstream.pushed_referrer(&image, &digest, SIGNATURE).await;
    let index = oci::image_index(&[(&signature, &signature_digest)]);
    let fallback = digest.replace(':', "-");
    upstream.pushed_index(&fallback, &index).await;
    let served = upstream
        .serve_refusing(StatusCode::NOT_FOUND, |path| path.contains("/referrers/"))
        .await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    mirror.manifest("v1").await;
    served.stop();
    let referrers = mirror.referrers(&digest, "").await.json();
    assert_eq!(referrers["manifests"][0]["digest"], signature_digest);
}

#[tokio::test]
async fn holds_what_is_attached_to_an_image_before_the_image() {
    let upstream = Registry::start().await;
    let (image, digest) = upstream.pushed_manifest("v1").await;
    let (_, signature) = upstream.pushed_referrer(&image, &digest, SIGNATURE).await;
    let (served, held_back) = upstream.serve_holding_back(&signature).await;
    held_back.hold();
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    let held = async {
        held_back.holds_one().await;
        let held = is_held(&mirror, &digest).await;
        held_back.release();
        held
    };
    let (_, is_held_meanwhile) = tokio::join!(mirror.manifest("v1"), held);
    assert!(!is_held_meanwhile);
    assert!(is_held(&mirror, &digest).await);
}

#[tokio::test]
async fn fetches_the_referrers_of_an_index_with_it() {
    let upstream = Registry::start().await;
    let (platform, platform_digest) = upstream.pushed_manifest("amd64").await;
    let index = oci::image_index(&[(&platform, &platform_digest)]);
    let digest = oci::blob_digest(&index);
    upstream.pushed_index("v1", &index).await;
    let (_, signature) = upstream.pushed_referrer(&index, &digest, SIGNATURE).await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    mirror.manifest("v1").await;
    let referrers = mirror.referrers(&digest, "").await.json();
    assert_eq!(referrers["manifests"][0]["digest"], signature);
}

#[tokio::test]
async fn asks_nothing_more_about_a_referrer_asked_for_itself() {
    let upstream = Registry::start().await;
    let (image, digest) = upstream.pushed_manifest("v1").await;
    let (_, signature) = upstream.pushed_referrer(&image, &digest, SIGNATURE).await;
    let served = upstream
        .serve_refusing(StatusCode::INTERNAL_SERVER_ERROR, is_about_attachments)
        .await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    mirror.manifest(&signature).await;
    assert!(!is_still_to_ask(&mirror, &signature).await);
}

#[tokio::test]
async fn asks_nothing_more_about_what_cosign_2_stored_under_a_tag() {
    let upstream = Registry::start().await;
    let (_, digest) = upstream.pushed_manifest("v1").await;
    let tag = cosign_tag(&digest, "sig");
    let (_, signature) = upstream.pushed_manifest(&tag).await;
    let served = upstream
        .serve_refusing(StatusCode::INTERNAL_SERVER_ERROR, |path| {
            path.contains("/referrers/")
        })
        .await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    mirror.manifest(&tag).await;
    assert!(!is_still_to_ask(&mirror, &signature).await);
}

#[tokio::test]
async fn fetches_no_more_referrers_than_are_ever_judged() {
    let upstream = Registry::start().await;
    let (image, digest) = upstream.pushed_manifest("v1").await;
    for _ in 0..=MOST_ATTACHMENTS {
        upstream.pushed_referrer(&image, &digest, SIGNATURE).await;
    }
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    mirror.manifest("v1").await;
    let referrers = mirror.referrers(&digest, "").await.json();
    let held = referrers["manifests"].as_array().expect("a list").len();
    assert_eq!(held, MOST_ATTACHMENTS);
}

#[tokio::test]
async fn fetches_the_signature_though_as_many_others_as_it_takes_come_before_it() {
    let upstream = Registry::start().await;
    let (image, digest) = upstream.pushed_manifest("v1").await;
    let mut others = Vec::new();
    for _ in 0..MOST_ATTACHMENTS {
        let other = "application/vnd.example.scan";
        others.push(upstream.pushed_referrer(&image, &digest, other).await.1);
    }
    let last = others.into_iter().max().expect("others");
    let signature = loop {
        let (_, signature) = upstream.pushed_referrer(&image, &digest, SIGNATURE).await;
        if signature > last {
            break signature;
        }
        upstream.deleted_manifest(&signature).await;
    };
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    mirror.manifest("v1").await;
    assert!(is_held(&mirror, &signature).await);
}

#[tokio::test]
async fn is_still_to_ask_when_either_question_goes_unanswered() {
    let upstream = Registry::start().await;
    let (_, digest) = upstream.pushed_manifest("v1").await;
    let status = StatusCode::INTERNAL_SERVER_ERROR;
    for unanswered in ["/referrers/", ".sig", ".att", ".sbom"] {
        let served = upstream
            .serve_refusing(status, move |path| path.contains(unanswered))
            .await;
        let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
        mirror.manifest("v1").await;
        assert!(is_still_to_ask(&mirror, &digest).await, "{unanswered}");
    }
}

#[tokio::test]
async fn holds_the_signature_its_upstream_gave_though_another_question_goes_unanswered() {
    let upstream = Registry::start().await;
    let (_, digest) = upstream.pushed_manifest("v1").await;
    let signed = cosign_tag(&digest, "sig");
    let (_, signature) = upstream.pushed_manifest(&signed).await;
    let status = StatusCode::INTERNAL_SERVER_ERROR;
    for unanswered in ["/referrers/", ".sbom"] {
        let served = upstream
            .serve_refusing(status, move |path| path.contains(unanswered))
            .await;
        let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
        mirror.manifest("v1").await;
        assert!(is_held(&mirror, &signature).await, "{unanswered}");
    }
}

#[tokio::test]
async fn is_still_to_ask_when_an_attachment_it_lists_cannot_be_fetched() {
    let upstream = Registry::start().await;
    let (image, digest) = upstream.pushed_manifest("v1").await;
    let (_, signature) = upstream.pushed_referrer(&image, &digest, SIGNATURE).await;
    let status = StatusCode::INTERNAL_SERVER_ERROR;
    let served = upstream
        .serve_refusing(status, move |path| path.ends_with(&signature))
        .await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    mirror.manifest("v1").await;
    assert!(is_still_to_ask(&mirror, &digest).await);
}

#[tokio::test]
async fn serves_an_image_whose_upstream_fails_to_say_what_is_attached_to_it() {
    let upstream = Registry::start().await;
    let (image, digest) = upstream.pushed_manifest("v1").await;
    for status in [
        StatusCode::INTERNAL_SERVER_ERROR,
        StatusCode::TOO_MANY_REQUESTS,
        StatusCode::FORBIDDEN,
    ] {
        let served = upstream.serve_refusing(status, is_about_attachments).await;
        let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
        assert_eq!(mirror.manifest("v1").await.body, image, "{status}");
        assert!(is_still_to_ask(&mirror, &digest).await, "{status}");
    }
}

#[tokio::test]
async fn serves_an_image_whose_upstream_is_silent_about_what_is_attached_to_it() {
    let upstream = Registry::start().await;
    let (image, digest) = upstream.pushed_manifest("v1").await;
    let (_, signature) = upstream.pushed_referrer(&image, &digest, SIGNATURE).await;
    let (served, held_back) = upstream.serve_holding_back(&signature).await;
    held_back.hold();
    let url = served.repository_url(&upstream.name);
    let mirror = Registry::mirroring_asking_within(&url, Duration::from_millis(500)).await;
    let asked = Instant::now();
    assert_eq!(mirror.manifest("v1").await.body, image);
    assert!(asked.elapsed() < Duration::from_secs(10));
    assert!(is_still_to_ask(&mirror, &digest).await);
}

#[tokio::test]
async fn has_nothing_left_to_ask_about_an_image_nothing_is_attached_to() {
    let upstream = Registry::start().await;
    let (_, digest) = upstream.pushed_manifest("v1").await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    mirror.manifest("v1").await;
    assert!(!is_still_to_ask(&mirror, &digest).await);
}

#[tokio::test]
async fn forgets_what_was_left_to_ask_about_an_image_once_it_is_deleted() {
    let upstream = Registry::start().await;
    let (_, digest) = upstream.pushed_manifest("v1").await;
    let status = StatusCode::INTERNAL_SERVER_ERROR;
    let served = upstream.serve_refusing(status, is_about_attachments).await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    mirror.manifest("v1").await;
    mirror.deleted_manifest(&digest).await;
    assert!(!is_still_to_ask(&mirror, &digest).await);
}

#[tokio::test]
async fn ignores_a_referrer_whose_bytes_are_not_those_its_digest_names() {
    let upstream = Registry::start().await;
    let (image, digest) = upstream.pushed_manifest("v1").await;
    let (_, signature) = upstream.pushed_referrer(&image, &digest, SIGNATURE).await;
    let served = upstream.serve_other_bytes_under(&signature).await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    mirror.manifest("v1").await;
    let referrers = mirror.referrers(&digest, "").await.json();
    assert_eq!(referrers["manifests"], serde_json::json!([]));
}

const SBOM: &str = "application/vnd.cyclonedx+json";

#[tokio::test]
async fn fetches_the_signature_of_an_sbom_referring_to_an_image_with_it() {
    let upstream = Registry::start().await;
    let (image, digest) = upstream.pushed_manifest("v1").await;
    let (sbom, sbom_digest) = upstream.pushed_referrer(&image, &digest, SBOM).await;
    let (_, signature) = upstream
        .pushed_referrer(&sbom, &sbom_digest, SIGNATURE)
        .await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;

    mirror.manifest("v1").await;

    assert!(is_held(&mirror, &signature).await);
}

#[tokio::test]
async fn fetches_what_cosign_2_stored_under_the_signature_tag_of_an_sbom() {
    let upstream = Registry::start().await;
    let (image, digest) = upstream.pushed_manifest("v1").await;
    let (_, sbom_digest) = upstream.pushed_referrer(&image, &digest, SBOM).await;
    let tag = cosign_tag(&sbom_digest, "sig");
    let (signature, _) = upstream.pushed_manifest(&tag).await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;

    mirror.manifest("v1").await;
    served.stop();

    assert_eq!(mirror.manifest(&tag).await.body, signature);
}

#[tokio::test]
async fn fetches_the_signature_of_an_sbom_cosign_2_stored_under_the_tag_of_an_image() {
    let upstream = Registry::start().await;
    let (_, digest) = upstream.pushed_manifest("v1").await;
    let (_, sbom_digest) = upstream.pushed_manifest(&cosign_tag(&digest, "sbom")).await;
    let tag = cosign_tag(&sbom_digest, "sig");
    let (signature, _) = upstream.pushed_manifest(&tag).await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;

    mirror.manifest("v1").await;
    served.stop();

    assert_eq!(mirror.manifest(&tag).await.body, signature);
}

#[tokio::test]
async fn fetches_the_signature_of_an_sbom_held_before_without_it() {
    let upstream = Registry::start().await;
    let (image, digest) = upstream.pushed_manifest("v1").await;
    let (sbom, sbom_digest) = upstream.pushed_referrer(&image, &digest, SBOM).await;
    let (_, signature) = upstream
        .pushed_referrer(&sbom, &sbom_digest, SIGNATURE)
        .await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    mirror.manifest(&sbom_digest).await;

    mirror.manifest("v1").await;

    assert!(is_held(&mirror, &signature).await);
}

#[tokio::test]
async fn fetches_nothing_attached_to_a_signature_of_an_image() {
    let upstream = Registry::start().await;
    let (image, digest) = upstream.pushed_manifest("v1").await;
    let (signature, signature_digest) = upstream.pushed_referrer(&image, &digest, SIGNATURE).await;
    let (_, below) = upstream
        .pushed_referrer(&signature, &signature_digest, SIGNATURE)
        .await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;

    mirror.manifest("v1").await;

    assert!(!is_held(&mirror, &below).await);
}

#[tokio::test]
async fn fetches_the_signatures_of_an_sbom_within_the_attachments_fetched_in_all() {
    let upstream = Registry::start().await;
    let (image, digest) = upstream.pushed_manifest("v1").await;
    for _ in 0..MOST_ATTACHMENTS - 2 {
        let other = "application/vnd.example.scan";
        upstream.pushed_referrer(&image, &digest, other).await;
    }
    let (sbom, sbom_digest) = upstream.pushed_referrer(&image, &digest, SBOM).await;
    let mut signatures = Vec::new();
    for _ in 0..2 {
        signatures.push(
            upstream
                .pushed_referrer(&sbom, &sbom_digest, SIGNATURE)
                .await
                .1,
        );
    }
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;

    mirror.manifest("v1").await;

    let mut held = 0;
    for signature in &signatures {
        held += usize::from(is_held(&mirror, signature).await);
    }
    assert_eq!(held, 1);
}

#[tokio::test]
async fn asks_nothing_about_what_signs_an_sbom_once_as_many_attachments_as_are_judged_are_fetched()
{
    let upstream = Registry::start().await;
    let (image, digest) = upstream.pushed_manifest("v1").await;
    for _ in 0..MOST_ATTACHMENTS - 1 {
        let other = "application/vnd.example.scan";
        upstream.pushed_referrer(&image, &digest, other).await;
    }
    let (_, sbom_digest) = upstream.pushed_referrer(&image, &digest, SBOM).await;
    let signing = sbom_digest.replace(':', "-");
    let served = upstream
        .serve_refusing(StatusCode::INTERNAL_SERVER_ERROR, move |path| {
            path.ends_with(&format!("/referrers/{sbom_digest}")) || path.contains(&signing)
        })
        .await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;

    mirror.manifest("v1").await;

    assert!(!is_still_to_ask(&mirror, &digest).await);
}
