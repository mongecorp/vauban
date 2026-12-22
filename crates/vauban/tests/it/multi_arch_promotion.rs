//! A multi-arch image is promoted by what policy, judging for real, finds of each of its images.

use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::served_registry::{Answer, ServedRegistry};

const BUILT: &str = "team/built";
const RELEASED: &str = "team/released";
const INDEX: &str = "application/vnd.oci.image.index.v1+json";
const IMAGE: &str = "application/vnd.oci.image.manifest.v1+json";

/// One Debian package, installed: a composition Vauban reads whole.
const INSTALLED: &str = "Package: left-pad\nStatus: install ok installed\nArchitecture: all\nVersion: 1.0\nMaintainer: a\nDescription: b\n\n";
const DEBIAN: &str = "ID=debian\nVERSION_ID=\"12\"\n";

fn layer(files: &[(&str, &str)]) -> Vec<u8> {
    let mut archive = tar::Builder::new(Vec::new());
    for (path, content) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        archive
            .append_data(&mut header, path, content.as_bytes())
            .expect("a file is archived");
    }
    archive.into_inner().expect("a layer")
}

/// Pushes an image of `architecture` holding `files`, and answers how an index lists it.
fn image(registry: &ServedRegistry, architecture: &str, files: &[(&str, &str)]) -> Value {
    let config = json!({ "architecture": architecture, "os": "linux", "rootfs": { "type": "layers", "diff_ids": [] } });
    let (config, layer) = (config.to_string(), layer(files));
    let manifest = json!({
        "schemaVersion": 2, "mediaType": IMAGE,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": registry.uploads(BUILT, config.as_bytes()), "size": config.len(),
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": registry.uploads(BUILT, &layer), "size": layer.len(),
        }],
    })
    .to_string();
    json!({
        "mediaType": IMAGE, "digest": registry.pushes(BUILT, IMAGE, &manifest), "size": manifest.len(),
        "platform": { "os": "linux", "architecture": architecture },
    })
}

/// Pushes an index of `images`, and answers its digest.
fn index(registry: &ServedRegistry, images: &[&Value]) -> String {
    let index = json!({ "schemaVersion": 2, "mediaType": INDEX, "manifests": images });
    registry.pushes(BUILT, INDEX, &index.to_string())
}

/// What promoting `digest` is answered once `work` has evaluated all it lists.
fn promoted_once_evaluated(registry: &ServedRegistry, digest: &str) -> Answer {
    let promotion = json!({ "source": BUILT, "target": RELEASED, "digest": digest, "tag": "1.0" });
    let asked = Instant::now();
    loop {
        let answer = registry.asks(
            "POST",
            "/api/promotions",
            "application/json",
            promotion.to_string().as_bytes(),
        );
        let is_awaited = ["composition-not-recorded", "findings-not-matched"]
            .iter()
            .any(|awaited| answer.body.contains(awaited));
        if !is_awaited || asked.elapsed() > Duration::from_secs(20) {
            return answer;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn is_released(registry: &ServedRegistry, digest: &str) -> bool {
    let path = format!("/v2/{RELEASED}/manifests/{digest}");
    registry.asks("GET", &path, IMAGE, b"").status == 200
}

#[tokio::test]
async fn is_promoted_when_policy_finds_each_of_its_images_compliant() {
    let registry = ServedRegistry::holding(&[BUILT, RELEASED]).await;
    let files = [
        ("var/lib/dpkg/status", INSTALLED),
        ("etc/os-release", DEBIAN),
    ];
    let (amd64, arm64) = (
        image(&registry, "amd64", &files),
        image(&registry, "arm64", &files),
    );
    let index = index(&registry, &[&amd64, &arm64]);

    let answer = promoted_once_evaluated(&registry, &index);

    assert_eq!(answer.status, 201, "{}", answer.body);
    assert!(is_released(&registry, &index));
}

#[tokio::test]
async fn is_refused_whole_naming_the_image_policy_finds_non_compliant() {
    let registry = ServedRegistry::holding(&[BUILT, RELEASED]).await;
    let known = [
        ("var/lib/dpkg/status", INSTALLED),
        ("etc/os-release", DEBIAN),
    ];
    let (amd64, arm64) = (
        image(&registry, "amd64", &known),
        image(
            &registry,
            "arm64",
            &[("app/server", "nothing Vauban recognises")],
        ),
    );
    let index = index(&registry, &[&amd64, &arm64]);

    let answer = promoted_once_evaluated(&registry, &index);

    let refused = answer.json();
    assert_eq!(
        (answer.status, &refused["rule"], &refused["image"]),
        (
            403,
            &json!("known-composition"),
            &json!({ "digest": arm64["digest"], "platform": "linux/arm64" })
        )
    );
    let amd64 = amd64["digest"].as_str().expect("a digest");
    assert!(!is_released(&registry, amd64) && !is_released(&registry, &index));
}
