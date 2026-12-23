//! An image is judged for its signature once what is attached to it has been read.

use std::time::{Duration, Instant};

use serde_json::json;
use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;
use vauban_policy::application::port::Policies;
use vauban_policy::domain::{AuthoredRule, Policy, Rule};
use vauban_policy::infrastructure::postgres::PostgresPolicies;

use crate::served_registry::ServedRegistry;

const APP: &str = "team/app";
const IMAGE: &str = "application/vnd.oci.image.manifest.v1+json";
const SIMPLE_SIGNING: &str = "application/vnd.dev.cosign.simplesigning.v1+json";
const READ_AFTER: Duration = Duration::from_secs(3);

async fn a_signature_is_required(pool: &PgPool) {
    let policies = PostgresPolicies::new(pool.clone());
    let (version, _) = policies.current().await.expect("a policy is in force");
    let signed = Policy::new(vec![AuthoredRule {
        id: "signed".to_owned(),
        author: "alice".to_owned(),
        modified_at: OffsetDateTime::now_utc(),
        disabled_for: vec![],
        rule: Rule::SignatureRequired,
    }]);
    policies
        .supersede(version, &signed.expect("one rule"))
        .await
        .expect("the policy is in force");
}

fn digest_of(content: &[u8]) -> String {
    let hex: String = Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
}

/// A manifest of one uploaded layer of `media_type`.
fn manifest_of(registry: &ServedRegistry, media_type: &str, layer: &[u8]) -> String {
    let config =
        r#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}"#;
    json!({
        "schemaVersion": 2, "mediaType": IMAGE,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": registry.uploads(APP, config.as_bytes()), "size": config.len(),
        },
        "layers": [{
            "mediaType": media_type, "digest": registry.uploads(APP, layer), "size": layer.len(),
        }],
    })
    .to_string()
}

/// Has `work` owe `signature` a reading that it does not come to by itself.
async fn owed_a_reading(pool: &PgPool, signature: &str) {
    sqlx::query(
        "INSERT INTO outbox (id, topic, payload, available_at)
         VALUES ($1, 'artefact.ingested', $2, now() + interval '1 hour')",
    )
    .bind(Uuid::now_v7())
    .bind(json!({ "repository": APP, "digest": signature, "media_type": IMAGE }))
    .execute(pool)
    .await
    .expect("a reading is owed");
}

async fn no_longer_owed(pool: PgPool, signature: String) {
    tokio::time::sleep(READ_AFTER).await;
    sqlx::query("DELETE FROM outbox WHERE payload ->> 'digest' = $1")
        .bind(signature)
        .execute(&pool)
        .await
        .expect("the reading is no longer owed");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_first_pull_waits_until_the_signature_held_with_its_image_is_read() {
    let registry = ServedRegistry::holding(&[APP]).await;
    let pool = registry.database.pool().await;
    a_signature_is_required(&pool).await;
    sqlx::query("UPDATE repository SET is_enforcement_enabled = true")
        .execute(&pool)
        .await
        .expect("the repository enforces policy");
    let empty = tar::Builder::new(Vec::new());
    let empty = empty.into_inner().expect("a layer");
    let image = manifest_of(&registry, "application/vnd.oci.image.layer.v1.tar", &empty);
    let digest = digest_of(image.as_bytes());
    let signature = manifest_of(&registry, SIMPLE_SIGNING, b"signed by nobody");
    let tag = format!("{}.sig", digest.replace(':', "-"));
    let path = format!("/v2/{APP}/manifests/{tag}");
    let pushed = registry.asks("PUT", &path, IMAGE, signature.as_bytes());
    assert_eq!(pushed.status, 201, "{}", pushed.body);
    let signature = digest_of(signature.as_bytes());
    owed_a_reading(&pool, &signature).await;
    registry.pushes(APP, IMAGE, &image);

    let asked = Instant::now();
    let reading = tokio::spawn(no_longer_owed(pool, signature));
    let path = format!("/v2/{APP}/manifests/{digest}");
    let answer = registry.asks("GET", &path, IMAGE, b"");
    let waited = asked.elapsed();
    reading.await.expect("the reading ends");

    assert_eq!(answer.status, 403, "{}", answer.body);
    assert!(waited >= READ_AFTER, "judged after {waited:?}");
}
