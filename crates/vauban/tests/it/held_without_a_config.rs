//! An image manifest held before Vauban refused one that names no config is judged as an image's:
//! a pull from a repository that enforces policy meets a refusal with its reason, not an outage.

use std::time::{Duration, Instant};

use serde_json::json;
use vauban_identity_contract::PrincipalId;
use vauban_registry::application::port::Manifests;
use vauban_registry::domain::{PushedManifest, Referrer};
use vauban_registry::infrastructure::postgres::PostgresManifests;
use vauban_storage::contract::Digest;

use crate::served_registry::{Answer, ServedRegistry};

const APP: &str = "team/app";
const IMAGE: &str = "application/vnd.oci.image.manifest.v1+json";

/// An image manifest naming no config, held in [`APP`] as it was before a push of it was refused.
async fn held_without_a_config(registry: &ServedRegistry) -> Digest {
    let layer: Digest = registry.uploads(APP, b"a layer").parse().expect("a digest");
    let manifest = json!({
        "schemaVersion": 2, "mediaType": IMAGE,
        "layers": [{ "mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": layer.to_string(), "size": 7 }],
    })
    .to_string();
    let digest: Digest = registry
        .uploads(APP, manifest.as_bytes())
        .parse()
        .expect("a digest");
    let held = PushedManifest {
        repository: APP.parse().expect("a repository name"),
        digest: digest.clone(),
        media_type: IMAGE.to_owned(),
        tag: None,
        subject: None::<(Digest, Referrer)>,
        references: vec![layer],
        lists: Vec::new(),
        has_attachments_to_ask: false,
        is_pulled_through: false,
        pushed_by: PrincipalId::SYSTEM,
    };
    PostgresManifests::new(registry.database.pool().await)
        .record(&held)
        .await
        .expect("the manifest is recorded");
    digest
}

/// What pulling `digest` is answered once it is no longer being evaluated, or after 20 seconds.
fn pulled(registry: &ServedRegistry, digest: &Digest) -> Answer {
    let asked = Instant::now();
    loop {
        let answer = registry.asks("GET", &format!("/v2/{APP}/manifests/{digest}"), IMAGE, b"");
        if answer.status != 503 || asked.elapsed() > Duration::from_secs(20) {
            return answer;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[tokio::test]
async fn a_held_image_manifest_naming_no_config_is_refused_for_what_it_holds() {
    let registry = ServedRegistry::holding(&[APP]).await;
    sqlx::query("UPDATE repository SET is_enforcement_enabled = true WHERE name = $1")
        .bind(APP)
        .execute(&registry.database.pool().await)
        .await
        .expect("the repository enforces policy");

    let held = held_without_a_config(&registry).await;

    let answer = pulled(&registry, &held);
    assert_eq!(
        (answer.status, answer.body.contains("DENIED")),
        (403, true),
        "{}",
        answer.body
    );
}
