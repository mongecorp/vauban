//! The verdict asked of an index: it is judged image by image, and answers the verdict of each
//! image it lists, for the platform it lists it for.

use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::served_registry::ServedRegistry;

const APP: &str = "team/app";
const IMAGE: &str = "application/vnd.oci.image.manifest.v1+json";
const INDEX: &str = "application/vnd.oci.image.index.v1+json";

/// One Debian package, installed: a composition Vauban reads whole, and finds nothing against.
const INSTALLED: &str = "Package: left-pad\nStatus: install ok installed\nArchitecture: all\nVersion: 1.0\nMaintainer: a\nDescription: b\n\n";
const DEBIAN: &str = "ID=debian\nVERSION_ID=\"12\"\n";
const CLEAN: [(&str, &str); 2] = [
    ("var/lib/dpkg/status", INSTALLED),
    ("etc/os-release", DEBIAN),
];
const UNRECOGNISED: [(&str, &str); 1] = [("app/server", "nothing Vauban recognises")];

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

/// Pushes into [`APP`] an image for `architecture` holding `files`, and answers its digest.
fn image(registry: &ServedRegistry, architecture: &str, files: &[(&str, &str)]) -> String {
    let config = json!({ "architecture": architecture, "os": "linux", "rootfs": { "type": "layers", "diff_ids": [] } });
    let (config, layer) = (config.to_string(), layer(files));
    let manifest = json!({
        "schemaVersion": 2, "mediaType": IMAGE,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": registry.uploads(APP, config.as_bytes()), "size": config.len(),
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": registry.uploads(APP, &layer), "size": layer.len(),
        }],
    });
    registry.pushes(APP, IMAGE, &manifest.to_string())
}

/// Pushes into [`APP`] under `tag` an index listing `amd64` and `arm64` for their platforms.
fn index(registry: &ServedRegistry, tag: &str, amd64: &str, arm64: &str) {
    let index = json!({
        "schemaVersion": 2, "mediaType": INDEX,
        "manifests": [
            { "mediaType": IMAGE, "digest": amd64, "size": 2, "platform": { "architecture": "amd64", "os": "linux" } },
            { "mediaType": IMAGE, "digest": arm64, "size": 2, "platform": { "architecture": "arm64", "os": "linux", "variant": "v8" } },
        ],
    });
    let path = format!("/v2/{APP}/manifests/{tag}");
    let answer = registry.asks("PUT", &path, INDEX, index.to_string().as_bytes());
    assert_eq!(answer.status, 201, "{}", answer.body);
}

/// The verdict of each image the index under `tag` lists, as it is asked now.
fn image_verdicts_now(registry: &ServedRegistry, tag: &str) -> (Value, Vec<Value>) {
    let answer = registry.asks(
        "GET",
        &format!("/api/verdict?repository={APP}&reference={tag}"),
        "application/json",
        b"",
    );
    let verdict = answer.json();
    let images = verdict["images"].as_array().cloned().unwrap_or_default();
    let states = images
        .iter()
        .map(|image| image["verdict"].clone())
        .collect();
    (verdict["verdict"].clone(), states)
}

/// The same, once `work` has decided the index and each image it lists; past 20 s, a failure
/// that says what each image's own verdict answers.
fn image_verdicts(registry: &ServedRegistry, tag: &str) -> Vec<Value> {
    let asked = Instant::now();
    loop {
        let (verdict, images) = image_verdicts_now(registry, tag);
        let is_decided = verdict == json!("judged-by-image")
            && images
                .iter()
                .all(|image| *image == json!("compliant") || *image == json!("non-compliant"));
        if is_decided {
            return images;
        }
        assert!(
            asked.elapsed() < Duration::from_secs(20),
            "undecided after 20 s: {verdict}, {images:?}; each image's own verdict: {}",
            own_verdicts(registry, tag)
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// What each image the index under `tag` lists answers when its own verdict is read.
fn own_verdicts(registry: &ServedRegistry, tag: &str) -> String {
    let answer = registry.asks(
        "GET",
        &format!("/api/verdict?repository={APP}&reference={tag}"),
        "application/json",
        b"",
    );
    let images = answer.json()["images"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let read = images
        .iter()
        .filter_map(|image| image["affordances"]["read"]["href"].as_str());
    read.map(|href| registry.asks("GET", href, "application/json", b"").body)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Forgets every verdict kept of `image`, as before it is first judged.
async fn never_judged(registry: &ServedRegistry, image: &str) {
    let pool = registry.database.pool().await;
    sqlx::query("DELETE FROM verdict WHERE artefact_digest = $1")
        .bind(image)
        .execute(&pool)
        .await
        .expect("the verdicts are forgotten");
}

#[tokio::test]
async fn an_index_answers_the_refusal_of_an_image_it_lists() {
    let registry = ServedRegistry::holding(&[APP]).await;
    let amd64 = image(&registry, "amd64", &CLEAN);
    let arm64 = image(&registry, "arm64", &UNRECOGNISED);
    index(&registry, "refused", &amd64, &arm64);

    let verdicts = image_verdicts(&registry, "refused");

    assert_eq!(verdicts, [json!("compliant"), json!("non-compliant")]);
}

#[tokio::test]
async fn an_index_answers_an_image_it_lists_that_is_not_judged_yet_as_pending() {
    let registry = ServedRegistry::holding(&[APP]).await;
    let amd64 = image(&registry, "amd64", &CLEAN);
    let arm64 = image(&registry, "arm64", &CLEAN);
    index(&registry, "pending", &amd64, &arm64);
    image_verdicts(&registry, "pending");
    never_judged(&registry, &arm64).await;

    let verdicts = image_verdicts_now(&registry, "pending");

    assert_eq!(
        verdicts,
        (
            json!("judged-by-image"),
            vec![json!("compliant"), json!("pending")]
        )
    );
}

#[tokio::test]
async fn an_index_answers_each_image_it_lists_compliant_when_each_is() {
    let registry = ServedRegistry::holding(&[APP]).await;
    let amd64 = image(&registry, "amd64", &CLEAN);
    let arm64 = image(&registry, "arm64", &CLEAN);
    index(&registry, "clean", &amd64, &arm64);

    let verdicts = image_verdicts(&registry, "clean");

    assert_eq!(verdicts, [json!("compliant"), json!("compliant")]);
}
