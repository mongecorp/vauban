//! `keep-last` counts images: what an index lists and what is attached to an image stay with it,
//! and go with it, when `vauban maintain` applies retention.

use serde_json::{Value, json};

use crate::served_registry::ServedRegistry;

const APP: &str = "team/app";
const IMAGE: &str = "application/vnd.oci.image.manifest.v1+json";
const INDEX: &str = "application/vnd.oci.image.index.v1+json";

/// Every manifest one image is made of, as Docker builds one by default, signed and given an SBOM.
struct BuiltImage {
    index: String,
    platform: String,
    attestation: String,
    signature: String,
    sbom: String,
}

impl BuiltImage {
    fn manifests(&self) -> [&String; 5] {
        [
            &self.index,
            &self.platform,
            &self.attestation,
            &self.signature,
            &self.sbom,
        ]
    }
}

fn manifest(registry: &ServedRegistry, marked: &str, extra: Value) -> String {
    let config = json!({ "architecture": "amd64", "os": "linux", "marked": marked }).to_string();
    let layer = format!("layer of {marked}");
    let mut manifest = json!({
        "schemaVersion": 2, "mediaType": IMAGE,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": registry.uploads(APP, config.as_bytes()), "size": config.len(),
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": registry.uploads(APP, layer.as_bytes()), "size": layer.len(),
        }],
    });
    for (field, value) in extra.as_object().expect("fields") {
        manifest[field] = value.clone();
    }
    manifest.to_string()
}

/// Pushes `tag` as `docker buildx build --push` does: an index of the image and its provenance
/// attestation, then a signature under the index's tag and an SBOM that refers to it.
fn built(registry: &ServedRegistry, tag: &str) -> BuiltImage {
    let platform_manifest = manifest(registry, &format!("{tag} platform"), json!({}));
    let platform = registry.pushes(APP, IMAGE, &platform_manifest);
    let attestation_manifest = manifest(registry, &format!("{tag} attestation"), json!({}));
    let attestation = registry.pushes(APP, IMAGE, &attestation_manifest);
    let index = json!({
        "schemaVersion": 2, "mediaType": INDEX,
        "manifests": [
            { "mediaType": IMAGE, "digest": platform, "size": platform_manifest.len(),
              "platform": { "architecture": "amd64", "os": "linux" } },
            { "mediaType": IMAGE, "digest": attestation, "size": attestation_manifest.len(),
              "platform": { "architecture": "unknown", "os": "unknown" },
              "annotations": {
                "vnd.docker.reference.type": "attestation-manifest",
                "vnd.docker.reference.digest": platform,
              } },
        ],
    })
    .to_string();
    let path = format!("/v2/{APP}/manifests/{tag}");
    let answer = registry.asks("PUT", &path, INDEX, index.as_bytes());
    assert_eq!(answer.status, 201, "{}", answer.body);
    let index_digest = format!("sha256:{}", sha256_hex(index.as_bytes()));
    let signature_manifest = manifest(registry, &format!("{tag} signature"), json!({}));
    let signature_tag = format!("{}.sig", index_digest.replace(':', "-"));
    let answer = registry.asks(
        "PUT",
        &format!("/v2/{APP}/manifests/{signature_tag}"),
        IMAGE,
        signature_manifest.as_bytes(),
    );
    assert_eq!(answer.status, 201, "{}", answer.body);
    let signature = format!("sha256:{}", sha256_hex(signature_manifest.as_bytes()));
    let sbom_manifest = manifest(
        registry,
        &format!("{tag} sbom"),
        json!({
            "artifactType": "application/spdx+json",
            "subject": { "mediaType": INDEX, "digest": index_digest, "size": index.len() },
        }),
    );
    let sbom = registry.pushes(APP, IMAGE, &sbom_manifest);
    BuiltImage {
        index: index_digest,
        platform,
        attestation,
        signature,
        sbom,
    }
}

fn sha256_hex(content: &[u8]) -> String {
    use sha2::{Digest as _, Sha256};
    Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn is_held(registry: &ServedRegistry, digest: &str) -> bool {
    registry
        .asks("HEAD", &format!("/v2/{APP}/manifests/{digest}"), IMAGE, b"")
        .status
        == 200
}

#[tokio::test(flavor = "multi_thread")]
async fn keep_last_keeps_the_last_images_whole_and_expires_the_others_whole() {
    let registry = ServedRegistry::holding(&[APP]).await;
    let pool = registry.database.pool().await;
    sqlx::query("UPDATE repository SET keep_last = 2 WHERE name = $1")
        .bind(APP)
        .execute(&pool)
        .await
        .expect("the repository keeps its last two images");
    let images = ["1.0", "1.1", "1.2"].map(|tag| built(&registry, tag));

    let maintained = registry.database.vauban("maintain").output();
    let maintained = maintained.expect("vauban maintain runs");
    assert!(maintained.status.success(), "{maintained:?}");

    let held = images.map(|image| image.manifests().map(|digest| is_held(&registry, digest)));
    assert_eq!(held, [[false; 5], [true; 5], [true; 5]]);
}
