//! The signatures and attestations held beside an artefact, by what refers to it and by the tags
//! cosign 2 stores them under.

use axum::http::{Method, StatusCode};
use vauban_registry::contract::{ArtefactAttachments, HeldReferrers, MOST_ATTACHMENTS};
use vauban_registry::infrastructure::postgres::PostgresPlacements;

use crate::oci::Registry;

const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const BUNDLE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";

async fn attached_to(registry: &Registry, digest: &str) -> Vec<String> {
    let attached = PostgresPlacements::new(registry.pool())
        .attached_to(&digest.parse().expect("a digest"))
        .await
        .expect("the attachments are readable");
    attached.iter().map(ToString::to_string).collect()
}

/// Pushes a manifest under the tag cosign 2 stores `kind` of `image` under; answers its digest.
async fn pushed_under_a_tag_of(registry: &Registry, image: &str, kind: &str) -> String {
    let (manifest, digest) = registry.image_manifest().await;
    let tag = format!("{}.{kind}", image.replace(':', "-"));
    let uri = format!("/v2/{}/manifests/{tag}", registry.name);
    let headers = [("content-type", OCI_MANIFEST)];
    let pushed = registry.send(Method::PUT, &uri, &headers, manifest).await;
    assert_eq!(pushed.status, StatusCode::CREATED);
    digest
}

#[tokio::test]
async fn a_signature_that_refers_to_an_image_is_attached_to_it() {
    let registry = Registry::start().await;
    let (image, digest) = registry.pushed_manifest("v1").await;

    let (_, signature) = registry.pushed_referrer(&image, &digest, BUNDLE).await;

    assert_eq!(attached_to(&registry, &digest).await, [signature]);
}

#[tokio::test]
async fn what_cosign_2_stores_under_the_tags_of_an_image_is_attached_to_it() {
    let registry = Registry::start().await;
    let (_, digest) = registry.pushed_manifest("v1").await;

    let mut stored = [
        pushed_under_a_tag_of(&registry, &digest, "sig").await,
        pushed_under_a_tag_of(&registry, &digest, "att").await,
    ];

    stored.sort();
    assert_eq!(attached_to(&registry, &digest).await, stored);
}

#[tokio::test]
async fn what_is_neither_a_signature_nor_an_attestation_is_left_out_of_the_most_told_of() {
    let registry = Registry::start().await;
    let (image, digest) = registry.pushed_manifest("v1").await;
    for note in 0..=MOST_ATTACHMENTS {
        let kind = format!("application/vnd.example.note.{note}");
        registry.pushed_referrer(&image, &digest, &kind).await;
    }

    let (_, signature) = registry.pushed_referrer(&image, &digest, BUNDLE).await;

    assert_eq!(attached_to(&registry, &digest).await, [signature]);
}

#[tokio::test]
async fn an_image_nothing_refers_to_has_no_attachment() {
    let registry = Registry::start().await;
    let (_, digest) = registry.pushed_manifest("v1").await;

    assert!(attached_to(&registry, &digest).await.is_empty());
}

#[tokio::test]
async fn a_manifest_that_refers_to_another_is_a_referrer_where_it_is_held_and_nowhere_else() {
    let registry = Registry::start().await;
    let (image, digest) = registry.pushed_manifest("v1").await;
    let (_, sbom) = registry
        .pushed_referrer(&image, &digest, "application/spdx+json")
        .await;
    let (image, sbom) = (
        digest.parse().expect("a digest"),
        sbom.parse().expect("a digest"),
    );

    let are_referrers = PostgresPlacements::new(registry.pool())
        .are_referrers(&[
            (&registry.name, &image),
            (&registry.name, &sbom),
            ("nowhere/declared", &sbom),
        ])
        .await
        .expect("the referrers are readable");

    assert_eq!(are_referrers, [false, true, false]);
}
