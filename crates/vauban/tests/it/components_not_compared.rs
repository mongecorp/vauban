//! An artefact says how many of its components were not compared with any advisory, and is served as it
//! was judged all the same.

use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::served_registry::ServedRegistry;

pub const APP: &str = "team/app";
const IMAGE: &str = "application/vnd.oci.image.manifest.v1+json";
const INSTALLED: &str = "Package: left-pad\nStatus: install ok installed\nArchitecture: all\nVersion: 1.0\nMaintainer: a\nDescription: b\n\n";
const DEBIAN: &str = "ID=debian\nVERSION_ID=\"12\"\n";

/// Pushes an image of one Debian package into [`APP`], and answers its digest.
pub fn debian_image(registry: &ServedRegistry) -> String {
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
    let layer = archive.into_inner().expect("a layer");
    let config =
        br#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}"#;
    let manifest = json!({
        "schemaVersion": 2, "mediaType": IMAGE,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": registry.uploads(APP, config), "size": config.len(),
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": registry.uploads(APP, &layer), "size": layer.len(),
        }],
    });
    registry.pushes(APP, IMAGE, &manifest.to_string())
}

/// The image's verdict in [`APP`] once it is judged.
pub async fn judged(registry: &ServedRegistry, image: &str) -> Value {
    let path = format!("/api/artefacts/{image}/verdicts");
    let asked = Instant::now();
    loop {
        let verdict = registry.reads_signed_in(&path).json()["verdicts"][0].clone();
        if verdict["verdict"] == "compliant" || verdict["verdict"] == "non-compliant" {
            return verdict;
        }
        assert!(
            asked.elapsed() < Duration::from_secs(20),
            "undecided after 20 s: {verdict}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn an_image_whose_advisories_are_not_loaded_says_so_wherever_it_is_shown() {
    let registry = ServedRegistry::holding(&[APP]).await;
    let image = debian_image(&registry);

    let verdict = judged(&registry, &image).await;
    let findings = registry
        .reads_signed_in(&format!("/api/artefacts/{image}/findings"))
        .json();
    let listed = registry.reads_signed_in("/api/artefacts").json();

    let none_compared =
        json!({ "components": 1, "uncompared": 1, "uncomparedSystems": ["Debian 12"] });
    assert_eq!(
        (
            &verdict["verdict"],
            &verdict["comparison"],
            &findings["comparison"],
            &listed["artefacts"][0]["uncompared"]
        ),
        (
            &json!("compliant"),
            &none_compared,
            &none_compared,
            &json!(1)
        )
    );
}
