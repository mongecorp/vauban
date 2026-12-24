//! In a repository that enforces policy, a signature pushed beside an image is served, recognised
//! by what it holds, though policy refuses it as an image; what holds anything else is judged as
//! an image, and an SBOM pushed as a referrer is served as it is.

use std::time::{Duration, Instant};

use serde_json::json;
use sha2::{Digest as _, Sha256};

use crate::served_registry::{Answer, ServedRegistry};

const APP: &str = "team/app";
const IMAGE: &str = "application/vnd.oci.image.manifest.v1+json";
const SIMPLE_SIGNING: &str = "application/vnd.dev.cosign.simplesigning.v1+json";
const CYCLONEDX: &str = "application/vnd.cyclonedx+json";
/// The media type cosign 2 gives an SPDX JSON document it attaches under an image's tag.
const SPDX_UNDER_A_TAG: &str = "text/spdx+json";
const INSTALLED: &str = "Package: left-pad\nStatus: install ok installed\nArchitecture: all\nVersion: 1.0\nMaintainer: a\nDescription: b\n\n";
const DEBIAN: &str = "ID=debian\nVERSION_ID=\"12\"\n";

/// The registry, its one repository enforcing policy as it stands by default.
async fn enforcing() -> ServedRegistry {
    let registry = ServedRegistry::holding(&[APP]).await;
    sqlx::query("UPDATE repository SET is_enforcement_enabled = true WHERE name = $1")
        .bind(APP)
        .execute(&registry.database.pool().await)
        .await
        .expect("the repository enforces policy");
    registry
}

fn debian_layer() -> Vec<u8> {
    let mut archive = tar::Builder::new(Vec::new());
    for (path, content) in [
        ("var/lib/dpkg/status", INSTALLED),
        ("etc/os-release", DEBIAN),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        archive
            .append_data(&mut header, path, content.as_bytes())
            .expect("a file is archived");
    }
    archive.into_inner().expect("a layer")
}

/// A manifest of `layers`, each uploaded with its media type, and its `extra` fields.
fn manifest_of(
    registry: &ServedRegistry,
    layers: &[(&str, Vec<u8>)],
    extra: serde_json::Value,
) -> String {
    let config = json!({ "architecture": "amd64", "os": "linux", "rootfs": { "type": "layers", "diff_ids": [] } })
        .to_string();
    let layers: Vec<_> = layers
        .iter()
        .map(|(media_type, content)| {
            json!({ "mediaType": media_type, "digest": registry.uploads(APP, content), "size": content.len() })
        })
        .collect();
    let mut manifest = json!({
        "schemaVersion": 2, "mediaType": IMAGE,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": registry.uploads(APP, config.as_bytes()), "size": config.len(),
        },
        "layers": layers,
    });
    for (field, value) in extra.as_object().expect("fields") {
        manifest[field] = value.clone();
    }
    manifest.to_string()
}

fn image(registry: &ServedRegistry) -> String {
    let manifest = manifest_of(
        registry,
        &[("application/vnd.oci.image.layer.v1.tar", debian_layer())],
        json!({}),
    );
    registry.pushes(APP, IMAGE, &manifest)
}

/// Pushes `manifest` under `tag`, and answers its digest.
fn pushed_under(registry: &ServedRegistry, tag: &str, manifest: &str) -> String {
    let answer = registry.asks(
        "PUT",
        &format!("/v2/{APP}/manifests/{tag}"),
        IMAGE,
        manifest.as_bytes(),
    );
    assert_eq!(answer.status, 201, "{}", answer.body);
    let hex: String = Sha256::digest(manifest.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
}

fn signature_of(image: &str) -> Vec<u8> {
    json!({
        "critical": {
            "identity": { "docker-reference": "registry.example/team/app" },
            "image": { "docker-manifest-digest": image },
            "type": "cosign container image signature",
        },
        "optional": null,
    })
    .to_string()
    .into_bytes()
}

/// Signs `image` as cosign 2 does, under its tag, and answers the signature manifest's digest.
fn signed(registry: &ServedRegistry, image: &str) -> String {
    let manifest = manifest_of(
        registry,
        &[(SIMPLE_SIGNING, signature_of(image))],
        json!({}),
    );
    pushed_under(
        registry,
        &format!("{}.sig", image.replace(':', "-")),
        &manifest,
    )
}

/// The verdict a pull of `digest` would meet, as the lookup answers it.
fn looked_up(registry: &ServedRegistry, digest: &str) -> serde_json::Value {
    let address = format!("/api/verdict?repository={APP}&reference={digest}");
    let answer = registry.asks("GET", &address, "application/json", b"");
    assert_eq!(answer.status, 200, "{}", answer.body);
    serde_json::from_str(&answer.body).expect("a verdict")
}

/// What pulling `digest` is answered once it is evaluated.
fn pulled(registry: &ServedRegistry, digest: &str) -> Answer {
    let asked = Instant::now();
    loop {
        let answer = registry.asks("GET", &format!("/v2/{APP}/manifests/{digest}"), IMAGE, b"");
        if answer.status != 503 || asked.elapsed() > Duration::from_secs(20) {
            return answer;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[tokio::test]
async fn a_signature_cosign_stores_under_an_image_s_tag_is_served_beside_it() {
    let registry = enforcing().await;
    let image = image(&registry);

    let signature = signed(&registry, &image);

    assert_eq!(pulled(&registry, &signature).status, 200);
}

#[tokio::test]
async fn a_manifest_presenting_a_signature_it_does_not_hold_is_judged_as_an_image() {
    let registry = enforcing().await;
    let manifest = manifest_of(
        &registry,
        &[(SIMPLE_SIGNING, b"a filesystem".to_vec())],
        json!({}),
    );

    let pushed = registry.pushes(APP, IMAGE, &manifest);

    assert_eq!(pulled(&registry, &pushed).status, 403);
}

#[tokio::test]
async fn a_signature_about_an_image_the_repository_does_not_hold_is_judged_as_an_image() {
    let registry = enforcing().await;
    let elsewhere = format!("sha256:{}", "c".repeat(64));

    let signature = signed(&registry, &elsewhere);

    assert_eq!(pulled(&registry, &signature).status, 403);
}

#[tokio::test]
async fn the_lookup_answers_a_served_signature_as_attached_to_its_image() {
    let registry = enforcing().await;
    let image = image(&registry);
    let signature = signed(&registry, &image);
    pulled(&registry, &signature);

    let verdict = looked_up(&registry, &signature);

    assert_eq!(
        (
            &verdict["verdict"],
            &verdict["attachedTo"],
            verdict.get("refusal")
        ),
        (&json!("attached"), &json!(image), None)
    );
}

#[tokio::test]
async fn the_lookup_still_answers_a_manifest_with_no_signature_in_it_as_refused() {
    let registry = enforcing().await;
    let image = image(&registry);
    let manifest = manifest_of(
        &registry,
        &[(SIMPLE_SIGNING, b"a filesystem, not a signature".to_vec())],
        json!({}),
    );
    let presented = pushed_under(
        &registry,
        &format!("{}.sig", image.replace(':', "-")),
        &manifest,
    );
    pulled(&registry, &presented);

    assert_eq!(looked_up(&registry, &presented)["verdict"], "non-compliant");
}

#[tokio::test]
async fn an_sbom_pushed_as_a_referrer_of_an_image_is_served() {
    let registry = enforcing().await;
    let image = image(&registry);
    let manifest = manifest_of(
        &registry,
        &[(CYCLONEDX, cyclonedx())],
        json!({
            "artifactType": CYCLONEDX,
            "config": { "mediaType": "application/vnd.oci.empty.v1+json", "digest": registry.uploads(APP, b"{}"), "size": 2 },
            "subject": { "mediaType": IMAGE, "digest": image, "size": 1 },
        }),
    );

    let sbom = registry.pushes(APP, IMAGE, &manifest);

    assert_eq!(pulled(&registry, &sbom).status, 200);
}

#[tokio::test]
async fn an_sbom_cosign_2_stores_under_an_image_s_tag_is_judged_as_an_image() {
    let registry = enforcing().await;
    let image = image(&registry);
    let manifest = manifest_of(&registry, &[(SPDX_UNDER_A_TAG, spdx())], json!({}));

    let sbom = pushed_under(
        &registry,
        &format!("{}.sbom", image.replace(':', "-")),
        &manifest,
    );

    assert_eq!(pulled(&registry, &sbom).status, 403);
}

fn cyclonedx() -> Vec<u8> {
    json!({ "bomFormat": "CycloneDX", "specVersion": "1.6", "components": [] })
        .to_string()
        .into_bytes()
}

fn spdx() -> Vec<u8> {
    json!({ "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "packages": [] })
        .to_string()
        .into_bytes()
}
