//! What an advisory affects speaks of images, not of what is attached to them nor of the indexes
//! listing them: the counts and the lists under them say the same, on a running registry.

use serde_json::{Value, json};
use vauban_intel::application::port::AdvisorySets;
use vauban_intel::domain::Advisory;
use vauban_intel::infrastructure::postgres::PostgresAdvisorySets;

use crate::served_registry::ServedRegistry;
use crate::signed_on_its_index::{APP, IMAGE, image, index_listing};

pub const CVE: &str = "CVE-2099-0001";

/// Keeps a record of [`CVE`] naming the package every [`image`] installs.
pub async fn the_advisory(registry: &ServedRegistry) {
    let record = json!({
        "id": CVE, "modified": "2026-12-01T00:00:00Z",
        "affected": [{
            "package": { "ecosystem": "Debian:12", "name": "right-pad" },
            "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }] }],
        }],
    });
    let advisory = Advisory::from_osv(record.to_string().as_bytes()).expect("an OSV record");
    let sets = PostgresAdvisorySets::new(registry.database.pool().await);
    let set = sets.open().await.expect("a set opens");
    sets.record(set, "debian", &[advisory])
        .await
        .expect("the record is kept");
    sets.commit(set).await.expect("the set commits");
}

/// A manifest of one small layer that is no image Vauban reads, about `subject` where one is named.
fn attachment(registry: &ServedRegistry, content: &[u8], subject: Option<&str>) -> Value {
    let mut manifest = json!({
        "schemaVersion": 2, "mediaType": IMAGE,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": registry.uploads(APP, b"{}"), "size": 2,
        },
        "layers": [{
            "mediaType": "application/vnd.dev.cosign.simplesigning.v1+json",
            "digest": registry.uploads(APP, content), "size": content.len(),
        }],
    });
    if let Some(subject) = subject {
        manifest["subject"] = json!({ "mediaType": IMAGE, "digest": subject, "size": 2 });
    }
    manifest
}

/// How many artefacts `group` counts, and how many it lists.
fn counted_and_listed(affected: &Value, group: &str) -> (Option<u64>, Option<usize>) {
    let group = &affected[group];
    (
        group["count"].as_u64(),
        group["artefacts"].as_array().map(Vec::len),
    )
}

#[tokio::test]
async fn what_is_attached_to_an_image_is_neither_counted_nor_listed() {
    let registry = ServedRegistry::holding(&[APP]).await;
    the_advisory(&registry).await;
    let image = image(&registry, APP);
    let signature = attachment(&registry, b"a signature", None).to_string();
    let tag = format!("{}.sig", image.replace(':', "-"));
    let path = format!("/v2/{APP}/manifests/{tag}");
    let pushed = registry.asks("PUT", &path, IMAGE, signature.as_bytes());
    assert_eq!(pushed.status, 201, "{}", pushed.body);
    let attestation = attachment(&registry, b"an attestation", Some(&image));
    registry.pushes(APP, IMAGE, &attestation.to_string());
    registry.database.all_delivered().await;

    let affected = registry
        .reads_signed_in(&format!("/api/advisories/{CVE}/affected"))
        .json();

    assert_eq!(
        (
            counted_and_listed(&affected, "affected"),
            counted_and_listed(&affected, "undetermined"),
            &affected["unaffected"]["count"]
        ),
        ((Some(0), Some(0)), (Some(0), Some(0)), &json!(1)),
        "{affected}"
    );
}

#[tokio::test]
async fn an_index_is_neither_counted_nor_listed_and_the_image_it_lists_is_counted() {
    let registry = ServedRegistry::holding(&[APP]).await;
    the_advisory(&registry).await;
    let image = image(&registry, APP);
    let index = index_listing(&registry, APP, &image);
    registry.database.all_delivered().await;

    let affected = registry
        .reads_signed_in(&format!("/api/advisories/{CVE}/affected"))
        .json();
    let page = registry.reads_signed_in(&format!("/api/artefacts/{index}"));

    assert_eq!(
        (
            counted_and_listed(&affected, "affected"),
            counted_and_listed(&affected, "undetermined"),
            &affected["unaffected"]["count"],
            page.status
        ),
        ((Some(0), Some(0)), (Some(0), Some(0)), &json!(1), 200),
        "{affected}"
    );
}
