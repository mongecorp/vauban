//! A promotion takes what is attached to the image with it: the signatures cosign 2 stores under
//! the image's tag, and what refers to it, for an index and for each image it lists. No byte is
//! copied, a target's own signatures are never replaced by fewer, and no more than 64 of what
//! refers to one image are taken, its signatures first.

use crate::oci;

use axum::http::{Method, StatusCode};
use oci::{AskedGate, OCI_INDEX, OCI_MANIFEST, Registry};
use vauban_policy_contract::PromotionDecision;

const SIGNATURE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";
const COSIGN_SIGNATURE: &str = "https://sigstore.dev/cosign/sign/v1";
const PROVENANCE: &str = "https://slsa.dev/provenance/v1";

async fn promoting(target_rules: &str) -> (Registry, String) {
    let id = uuid::Uuid::now_v7().simple();
    let source = format!("built/{id}");
    let target = format!("releases/{id}");
    let registry = Registry::declaring_all(&[source, format!("{target}{target_rules}")]).await;
    let registry = registry.promoting(AskedGate::deciding(PromotionDecision::Promote));
    (registry, target)
}

/// The tag cosign 2 stores the signatures of `image` under.
fn signature_tag(image: &str) -> String {
    format!("{}.sig", image.replace(':', "-"))
}

/// Pushes into `repository`, under `image`'s signature tag, a manifest carrying `layers` as its
/// signatures; answers its bytes.
async fn signed_under_its_tag(
    registry: &Registry,
    repository: &str,
    image: &str,
    layers: &[&str],
) -> Vec<u8> {
    let config = registry.empty_config().await;
    let manifest = oci::image_manifest(&config, layers);
    registry.holding_blobs_of(repository, &manifest).await;
    let uri = format!("/v2/{repository}/manifests/{}", signature_tag(image));
    let response = registry
        .send(
            Method::PUT,
            &uri,
            &[("content-type", OCI_MANIFEST)],
            manifest.clone(),
        )
        .await;
    assert_eq!(response.status, StatusCode::CREATED);
    manifest
}

/// Pushes into `repository`, under `image`'s signature tag, a manifest as cosign 2 writes it: one
/// layer per signature, each the same payload, told apart by the signature it is annotated with.
async fn signed_as_cosign_2_does(
    registry: &Registry,
    repository: &str,
    image: &str,
    signatures: &[&str],
) -> Vec<u8> {
    let payload =
        format!("{{\"critical\":{{\"image\":{{\"docker-manifest-digest\":\"{image}\"}}}}}}");
    registry.stored_blob_of(payload.as_bytes()).await;
    let (size, payload) = (payload.len(), oci::blob_digest(payload.as_bytes()));
    let config = format!(
        "{{\"rootfs\":{{\"type\":\"layers\",\"diff_ids\":{:?}}}}}",
        vec![&payload; signatures.len()]
    );
    registry.stored_blob_of(config.as_bytes()).await;
    let config = oci::blob_digest(config.as_bytes());
    let layers: Vec<_> = signatures
        .iter()
        .map(|signature| {
            serde_json::json!({
                "mediaType": "application/vnd.dev.cosign.simplesigning.v1+json",
                "digest": payload,
                "size": size,
                "annotations": { "dev.cosignproject.cosign/signature": signature },
            })
        })
        .collect();
    let manifest = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": config, "size": 1 },
        "layers": layers,
    }))
    .expect("a manifest serialises");
    registry.holding_blobs_of(repository, &manifest).await;
    let uri = format!("/v2/{repository}/manifests/{}", signature_tag(image));
    let response = registry
        .send(
            Method::PUT,
            &uri,
            &[("content-type", OCI_MANIFEST)],
            manifest.clone(),
        )
        .await;
    assert_eq!(response.status, StatusCode::CREATED);
    manifest
}

/// Pushes a signature referring to `image` into the source; answers its digest.
async fn signed_by_a_referrer(registry: &Registry, image: &[u8], digest: &str) -> String {
    let referrer = oci::referrer_manifest(image, digest, SIGNATURE, &registry.empty_config().await);
    attached(registry, referrer).await
}

/// A referrer to `image` as cosign 3 writes one, stating `predicate` of it.
async fn stating(registry: &Registry, image: &[u8], digest: &str, predicate: &str) -> Vec<u8> {
    let referrer = oci::referrer_manifest(image, digest, SIGNATURE, &registry.empty_config().await);
    let mut referrer: serde_json::Value = serde_json::from_slice(&referrer).expect("a manifest");
    referrer["annotations"]["dev.sigstore.bundle.predicateType"] = predicate.into();
    serde_json::to_vec(&referrer).expect("a manifest serialises")
}

/// Pushes `referrer` into the source; answers its digest.
async fn attached(registry: &Registry, referrer: Vec<u8>) -> String {
    let referrer_digest = oci::blob_digest(&referrer);
    let uri = format!("/v2/{}/manifests/{referrer_digest}", registry.name);
    let response = registry
        .send(
            Method::PUT,
            &uri,
            &[("content-type", OCI_MANIFEST)],
            referrer,
        )
        .await;
    assert_eq!(response.status, StatusCode::CREATED);
    referrer_digest
}

/// The digests of what refers to `subject` in `repository`.
async fn referrers_in(registry: &Registry, repository: &str, subject: &str) -> Vec<String> {
    let uri = format!("/v2/{repository}/referrers/{subject}");
    let response = registry.send(Method::GET, &uri, &[], Vec::new()).await;
    response.json()["manifests"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|listed| listed["digest"].as_str().map(str::to_owned))
        .collect()
}

async fn layers(registry: &Registry, count: usize) -> Vec<String> {
    let mut layers = Vec::new();
    for _ in 0..count {
        layers.push(registry.stored_blob(16).await.0);
    }
    layers
}

#[tokio::test]
async fn takes_the_signatures_stored_under_the_image_s_tag_into_the_target() {
    let (registry, target) = promoting("").await;
    let (_, digest) = registry.pushed_manifest("1.0").await;
    let signed = layers(&registry, 1).await;
    let signatures = signed_under_its_tag(&registry, &registry.name, &digest, &[&signed[0]]).await;

    registry.promote(&target, &digest, "1.0", None).await;

    let served = registry.manifest_in(&target, &signature_tag(&digest)).await;
    assert_eq!((served.status, served.body), (StatusCode::OK, signatures));
}

#[tokio::test]
async fn takes_what_refers_to_the_image_into_the_target() {
    let (registry, target) = promoting("").await;
    let (image, digest) = registry.pushed_manifest("1.0").await;
    let referrer = signed_by_a_referrer(&registry, &image, &digest).await;

    registry.promote(&target, &digest, "1.0", None).await;

    assert_eq!(referrers_in(&registry, &target, &digest).await, [referrer]);
}

#[tokio::test]
async fn takes_what_is_attached_to_an_index_and_to_each_image_it_lists() {
    let (registry, target) = promoting("").await;
    let (amd64, amd64_digest) = registry.pushed_manifest("amd64").await;
    let index = oci::image_index(&[(&amd64, &amd64_digest)]);
    let index_digest = oci::blob_digest(&index);
    let uri = format!("/v2/{}/manifests/latest", registry.name);
    registry
        .send(
            Method::PUT,
            &uri,
            &[("content-type", OCI_INDEX)],
            index.clone(),
        )
        .await;
    let on_the_image = signed_by_a_referrer(&registry, &amd64, &amd64_digest).await;
    let signed = layers(&registry, 1).await;
    signed_under_its_tag(&registry, &registry.name, &index_digest, &[&signed[0]]).await;

    registry
        .promote(&target, &index_digest, "latest", None)
        .await;

    let index_signed = registry
        .manifest_in(&target, &signature_tag(&index_digest))
        .await;
    assert_eq!(
        (
            index_signed.status,
            referrers_in(&registry, &target, &amd64_digest).await
        ),
        (StatusCode::OK, vec![on_the_image])
    );
}

#[tokio::test]
async fn promoting_again_takes_a_signature_added_since() {
    let (registry, target) = promoting("").await;
    let (_, digest) = registry.pushed_manifest("1.0").await;
    let signed = layers(&registry, 2).await;
    signed_under_its_tag(&registry, &registry.name, &digest, &[&signed[0]]).await;
    registry.promote(&target, &digest, "1.0", None).await;
    let both = signed_under_its_tag(
        &registry,
        &registry.name,
        &digest,
        &[&signed[0], &signed[1]],
    )
    .await;

    registry.promote(&target, &digest, "1.0", None).await;

    let served = registry.manifest_in(&target, &signature_tag(&digest)).await;
    assert_eq!(served.body, both);
}

#[tokio::test]
async fn promoting_again_takes_a_signature_added_since_as_cosign_2_writes_it() {
    let (registry, target) = promoting("").await;
    let (_, digest) = registry.pushed_manifest("1.0").await;
    signed_as_cosign_2_does(&registry, &registry.name, &digest, &["first"]).await;
    registry.promote(&target, &digest, "1.0", None).await;
    let both =
        signed_as_cosign_2_does(&registry, &registry.name, &digest, &["first", "second"]).await;

    registry.promote(&target, &digest, "1.0", None).await;

    let served = registry.manifest_in(&target, &signature_tag(&digest)).await;
    assert_eq!(served.body, both);
}

#[tokio::test]
async fn never_replaces_the_target_s_signatures_with_fewer_as_cosign_2_writes_them() {
    let (registry, target) = promoting("").await;
    let (_, digest) = registry.pushed_manifest("1.0").await;
    signed_as_cosign_2_does(&registry, &registry.name, &digest, &["first"]).await;
    let held = signed_as_cosign_2_does(&registry, &target, &digest, &["first", "second"]).await;

    registry.promote(&target, &digest, "1.0", None).await;

    let served = registry.manifest_in(&target, &signature_tag(&digest)).await;
    assert_eq!(served.body, held);
}

#[tokio::test]
async fn keeps_the_target_s_signatures_where_each_holds_one_the_other_lacks() {
    let (registry, target) = promoting("").await;
    let (_, digest) = registry.pushed_manifest("1.0").await;
    signed_as_cosign_2_does(&registry, &registry.name, &digest, &["first", "second"]).await;
    let held = signed_as_cosign_2_does(&registry, &target, &digest, &["first", "third"]).await;

    registry.promote(&target, &digest, "1.0", None).await;

    let served = registry.manifest_in(&target, &signature_tag(&digest)).await;
    assert_eq!(served.body, held);
}

#[tokio::test]
async fn never_replaces_the_target_s_signatures_with_fewer() {
    let (registry, target) = promoting("").await;
    let (_, digest) = registry.pushed_manifest("1.0").await;
    let signed = layers(&registry, 2).await;
    signed_under_its_tag(&registry, &registry.name, &digest, &[&signed[0]]).await;
    let held = signed_under_its_tag(&registry, &target, &digest, &[&signed[0], &signed[1]]).await;

    let response = registry.promote(&target, &digest, "1.0", None).await;

    let served = registry.manifest_in(&target, &signature_tag(&digest)).await;
    assert_eq!((response.status, served.body), (StatusCode::CREATED, held));
}

#[tokio::test]
async fn an_immutable_target_keeps_the_signatures_it_holds_and_promotes() {
    let (registry, target) = promoting(";immutable").await;
    let (_, digest) = registry.pushed_manifest("1.0").await;
    let signed = layers(&registry, 2).await;
    signed_under_its_tag(
        &registry,
        &registry.name,
        &digest,
        &[&signed[0], &signed[1]],
    )
    .await;
    let held = signed_under_its_tag(&registry, &target, &digest, &[&signed[0]]).await;

    let response = registry.promote(&target, &digest, "1.0", None).await;

    let served = registry.manifest_in(&target, &signature_tag(&digest)).await;
    assert_eq!((response.status, served.body), (StatusCode::CREATED, held));
}

#[tokio::test]
async fn copies_no_byte_of_what_it_takes() {
    let (registry, target) = promoting("").await;
    let (image, digest) = registry.pushed_manifest("1.0").await;
    signed_by_a_referrer(&registry, &image, &digest).await;
    let signed = layers(&registry, 1).await;
    signed_under_its_tag(&registry, &registry.name, &digest, &[&signed[0]]).await;
    let stored = registry.stored_objects();

    registry.promote(&target, &digest, "1.0", None).await;

    assert_eq!(registry.stored_objects(), stored);
}

#[tokio::test]
async fn takes_only_the_first_64_by_digest_of_what_refers_to_one_image() {
    let (registry, target) = promoting("").await;
    let (image, digest) = registry.pushed_manifest("1.0").await;
    let mut referrers = Vec::new();
    for _ in 0..65 {
        referrers.push(signed_by_a_referrer(&registry, &image, &digest).await);
    }
    referrers.sort();
    referrers.truncate(64);

    registry.promote(&target, &digest, "1.0", None).await;

    assert_eq!(referrers_in(&registry, &target, &digest).await, referrers);
}

#[tokio::test]
async fn takes_an_image_s_signature_though_64_attestations_come_before_it_by_digest() {
    let (registry, target) = promoting("").await;
    let (image, digest) = registry.pushed_manifest("1.0").await;
    let mut attestations = Vec::new();
    for _ in 0..64 {
        let attestation = stating(&registry, &image, &digest, PROVENANCE).await;
        attestations.push(attached(&registry, attestation).await);
    }
    attestations.sort();
    let signature = loop {
        let signature = stating(&registry, &image, &digest, COSIGN_SIGNATURE).await;
        if oci::blob_digest(&signature) > attestations[63] {
            break attached(&registry, signature).await;
        }
    };

    registry.promote(&target, &digest, "1.0", None).await;

    let taken = [&attestations[..63], &[signature]].concat();
    assert_eq!(referrers_in(&registry, &target, &digest).await, taken);
}
