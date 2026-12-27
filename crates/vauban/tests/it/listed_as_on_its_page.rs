//! The artefacts list gives an artefact the verdict its page gives, in a repository that does not
//! enforce policy as in one that does.

use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::served_registry::ServedRegistry;

const REPOSITORY: &str = "team/app";
const IMAGE: &str = "application/vnd.oci.image.manifest.v1+json";
const INDEX: &str = "application/vnd.oci.image.index.v1+json";

/// One Debian package, installed: a composition Vauban reads whole, and finds nothing against.
const INSTALLED: &str = "Package: left-pad\nStatus: install ok installed\nArchitecture: all\nVersion: 1.0\nMaintainer: a\nDescription: b\n\n";
const DEBIAN: &str = "ID=debian\nVERSION_ID=\"12\"\n";

fn layer() -> Vec<u8> {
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

/// Pushes an image Vauban finds nothing against, and answers how an index lists it.
fn pushed(registry: &ServedRegistry) -> Value {
    let config = json!({ "architecture": "amd64", "os": "linux", "rootfs": { "type": "layers", "diff_ids": [] } });
    let (config, layer) = (config.to_string(), layer());
    let manifest = json!({
        "schemaVersion": 2, "mediaType": IMAGE,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": registry.uploads(REPOSITORY, config.as_bytes()), "size": config.len(),
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": registry.uploads(REPOSITORY, &layer), "size": layer.len(),
        }],
    })
    .to_string();
    json!({
        "mediaType": IMAGE, "digest": registry.pushes(REPOSITORY, IMAGE, &manifest), "size": manifest.len(),
        "platform": { "os": "linux", "architecture": "amd64" },
    })
}

/// Pushes an index of `image`, and answers its digest.
fn indexed(registry: &ServedRegistry, image: &Value) -> String {
    let index = json!({ "schemaVersion": 2, "mediaType": INDEX, "manifests": [image] });
    registry.pushes(REPOSITORY, INDEX, &index.to_string())
}

/// What `verdict_of` reads once it is known and stops being `waiting`, or after half a minute.
fn once_not(waiting: &[&str], verdict_of: impl Fn() -> Value) -> Value {
    let asked = Instant::now();
    loop {
        let verdict = verdict_of();
        let is_waiting =
            verdict.is_null() || waiting.iter().any(|waiting| verdict == json!(waiting));
        if !is_waiting || asked.elapsed() > Duration::from_secs(30) {
            return verdict;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn on_its_page(registry: &ServedRegistry, digest: &str) -> Value {
    let answer = registry.reads_signed_in(&format!("/api/artefacts/{digest}/verdicts"));
    answer.json()["verdicts"]
        .as_array()
        .and_then(|verdicts| {
            verdicts
                .iter()
                .find(|verdict| verdict["repository"] == REPOSITORY)
        })
        .map_or(Value::Null, |verdict| verdict["verdict"].clone())
}

fn in_the_list(registry: &ServedRegistry, digest: &str) -> Value {
    let answer = registry.reads_signed_in("/api/artefacts");
    answer.json()["artefacts"]
        .as_array()
        .and_then(|listed| listed.iter().find(|listed| listed["digest"] == digest))
        .map_or(Value::Null, |listed| listed["verdict"].clone())
}

#[tokio::test]
async fn the_list_gives_the_verdict_the_page_gives_in_a_repository_that_does_not_enforce() {
    let registry = ServedRegistry::holding(&[REPOSITORY]).await;
    let digest = pushed(&registry)["digest"]
        .as_str()
        .expect("a digest")
        .to_owned();
    let page = once_not(&["pending", "unevaluable"], || {
        on_its_page(&registry, &digest)
    });

    let listed = once_not(&["pending", "unevaluable"], || {
        in_the_list(&registry, &digest)
    });

    assert_eq!((&page, &listed), (&json!("compliant"), &json!("compliant")));
}

#[tokio::test]
async fn the_list_gives_an_index_the_verdict_its_page_gives_in_a_repository_that_does_not_enforce()
{
    let registry = ServedRegistry::holding(&[REPOSITORY]).await;
    let index = indexed(&registry, &pushed(&registry));
    let page = once_not(&["pending"], || on_its_page(&registry, &index));

    let listed = once_not(&["pending"], || in_the_list(&registry, &index));

    assert_eq!(
        (&page, &listed),
        (&json!("judged-by-image"), &json!("judged-by-image"))
    );
}

/// Pushes a Helm chart, which Vauban reads no component of, and answers its digest.
fn pushed_chart(registry: &ServedRegistry) -> String {
    let config = json!({ "apiVersion": "v2", "name": "app", "version": "1.0.0" }).to_string();
    let chart = layer();
    let manifest = json!({
        "schemaVersion": 2, "mediaType": IMAGE,
        "config": {
            "mediaType": "application/vnd.cncf.helm.config.v1+json",
            "digest": registry.uploads(REPOSITORY, config.as_bytes()), "size": config.len(),
        },
        "layers": [{
            "mediaType": "application/vnd.cncf.helm.chart.content.v1.tar+gzip",
            "digest": registry.uploads(REPOSITORY, &chart), "size": chart.len(),
        }],
    });
    registry.pushes(REPOSITORY, IMAGE, &manifest.to_string())
}

/// Waits until an image pushed now is composed and judged: what was pushed before it is done with.
fn composed_since(registry: &ServedRegistry) {
    let image = pushed(registry);
    let digest = image["digest"].as_str().expect("a digest");
    let page = once_not(&["pending"], || on_its_page(registry, digest));
    assert_eq!(page, json!("compliant"));
}

#[tokio::test]
async fn the_list_gives_a_chart_first_listed_long_after_its_push_the_verdict_its_page_gives() {
    let registry = ServedRegistry::holding(&[REPOSITORY]).await;
    let chart = pushed_chart(&registry);
    composed_since(&registry);
    let page = on_its_page(&registry, &chart);

    let listed = once_not(&["pending"], || in_the_list(&registry, &chart));

    assert_eq!(
        (&page, &listed),
        (&json!("non-compliant"), &json!("non-compliant"))
    );
}
