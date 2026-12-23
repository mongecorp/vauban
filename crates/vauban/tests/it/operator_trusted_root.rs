//! An operator's own trusted root takes the place of the one built in: `maintain` judges anew by it
//! the signatures an earlier root did not know, and neither it nor `work` starts on an unusable one.

use std::io::Write;
use std::process::Output;

use serde_json::Value;
use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use tempfile::NamedTempFile;
use vauban_storage::contract::{BlobStore, Digest};

use crate::composition::store;
use crate::own_database::OwnDatabase;

const BUNDLE: &[u8] = include_bytes!(
    "../../../contexts/provenance/vauban-provenance/tests/signatures/cosign-keyless.sigstore.json"
);
const TRUSTED_ROOT: &[u8] = include_bytes!(
    "../../../contexts/provenance/vauban-provenance/tests/signatures/trusted_root.json"
);
/// cosign's v2.4.1 release, as cosign 2 signed it under its tag; its second layer is keyless.
const TAG_SIGNATURES: &[u8] = include_bytes!(
    "../../../contexts/provenance/vauban-provenance/tests/signatures/cosign2-tag-signature.manifest.json"
);
const TAG_PAYLOAD: &[u8] = include_bytes!(
    "../../../contexts/provenance/vauban-provenance/tests/signatures/cosign2-tag-signature.payload.json"
);
const IMAGE_SIGNED_UNDER_ITS_TAG: &str =
    "sha256:b03690aa52bfe94054187142fba24dc54137650682810633901767d8a3e15b31";
const SIGNED_IMAGE: &str =
    "sha256:c0a27beac000421ab241a3e6e5a26e2abf4a1b33b984303f32712903a120b9d5";

fn digest_of(content: &[u8]) -> Digest {
    let hex: String = Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}").parse().expect("a valid digest")
}

fn file_holding(content: &[u8]) -> NamedTempFile {
    let mut file = NamedTempFile::new().expect("a temporary file");
    file.write_all(content).expect("the file is written");
    file
}

/// Sigstore's trusted root, naming its transparency log by an id no signature has.
fn a_root_without_the_log() -> Vec<u8> {
    let mut root: Value = serde_json::from_slice(TRUSTED_ROOT).expect("the trusted root is JSON");
    for log in root["tlogs"].as_array_mut().expect("its logs") {
        log["logId"]["keyId"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into();
    }
    serde_json::to_vec(&root).expect("JSON serialises")
}

/// A signature refused by an earlier trusted root, which did not know its log.
async fn refused_as_unknown(pool: &PgPool) {
    let signature = format!("sha256:{}", "5".repeat(64));
    keep_as_unknown(pool, SIGNED_IMAGE, &signature, BUNDLE, "inclusion-proof").await;
}

/// The same, stored by cosign 2 under its image's tag.
async fn refused_as_unknown_under_a_tag(pool: &PgPool) {
    store()
        .put(&digest_of(TAG_PAYLOAD), TAG_PAYLOAD)
        .await
        .expect("the payload is stored");
    let manifest: Value = serde_json::from_slice(TAG_SIGNATURES).expect("a JSON manifest");
    let keyless = manifest["layers"][1]["annotations"]["dev.cosignproject.cosign/signature"]
        .as_str()
        .expect("a signature annotation");
    keep_as_unknown(
        pool,
        IMAGE_SIGNED_UNDER_ITS_TAG,
        &digest_of(keyless.as_bytes()).to_string(),
        TAG_SIGNATURES,
        "signed-promise",
    )
    .await;
}

async fn keep_as_unknown(
    pool: &PgPool,
    image: &str,
    signature: &str,
    read_from: &[u8],
    assurance: &str,
) {
    let document = digest_of(read_from);
    store()
        .put(&document, read_from)
        .await
        .expect("the document is stored");
    sqlx::query(
        "INSERT INTO signature_fact
             (artefact_digest, signature_digest, bundle_digest, trusted_root, refusal, assurance)
         VALUES ($1, $2, $3, 'sha256:' || repeat('0', 64), 'unknown-log', $4)",
    )
    .bind(image)
    .bind(signature)
    .bind(document.to_string())
    .bind(assurance)
    .execute(pool)
    .await
    .expect("the refusal is kept");
}

fn maintained_under(database: &OwnDatabase, trusted_root: &[u8]) {
    let root = file_holding(trusted_root);
    let maintained = started(database, "maintain", root.path().to_str().expect("a path"));
    assert!(maintained.status.success(), "{maintained:?}");
}

fn started(database: &OwnDatabase, command: &str, trusted_root: &str) -> Output {
    database
        .vauban(command)
        .env("VAUBAN_TRUSTED_ROOT", trusted_root)
        .env("VAUBAN_LISTEN", "127.0.0.1:0")
        .output()
        .expect("the vauban binary runs")
}

/// Who signed, why it is refused, and the root that said so.
async fn judged(pool: &PgPool) -> (Option<String>, Option<String>, String) {
    sqlx::query_as("SELECT identity, refusal, trusted_root FROM signature_fact")
        .fetch_one(pool)
        .await
        .expect("the signature is kept")
}

async fn revision(pool: &PgPool) -> Option<i64> {
    sqlx::query_scalar("SELECT max(revision) FROM provenance_recorded")
        .fetch_one(pool)
        .await
        .expect("the revisions are readable")
}

#[tokio::test]
async fn maintain_verifies_a_signature_once_the_operator_s_root_knows_its_log() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    refused_as_unknown(&pool).await;

    maintained_under(&database, TRUSTED_ROOT);

    assert_eq!(
        judged(&pool).await,
        (
            Some("keyless@projectsigstore.iam.gserviceaccount.com".to_owned()),
            None,
            digest_of(TRUSTED_ROOT).to_string()
        )
    );
    assert!(
        revision(&pool).await.is_some(),
        "the image is to be judged again"
    );
}

#[tokio::test]
async fn maintain_verifies_a_signature_stored_under_a_tag_once_the_root_knows_its_log() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    refused_as_unknown_under_a_tag(&pool).await;

    maintained_under(&database, TRUSTED_ROOT);

    assert_eq!(
        judged(&pool).await,
        (
            Some("keyless@projectsigstore.iam.gserviceaccount.com".to_owned()),
            None,
            digest_of(TRUSTED_ROOT).to_string()
        )
    );
}

#[tokio::test]
async fn the_operator_s_root_is_used_in_place_of_the_one_built_in() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    refused_as_unknown(&pool).await;
    let without_the_log = a_root_without_the_log();

    maintained_under(&database, &without_the_log);

    assert_eq!(
        judged(&pool).await,
        (
            None,
            Some("unknown-log".to_owned()),
            digest_of(&without_the_log).to_string()
        )
    );
    assert_eq!(revision(&pool).await, None);
}

#[tokio::test]
async fn neither_work_nor_maintain_starts_on_a_trusted_root_it_cannot_use() {
    let database = OwnDatabase::migrated().await;
    let unusable = file_holding(br#"{"tlogs":[]}"#);
    let unusable = unusable.path().to_str().expect("a path");

    for command in ["work", "maintain"] {
        for path in [unusable, "/no/such/trusted_root.json"] {
            let refused = started(&database, command, path);

            let said = String::from_utf8_lossy(&refused.stderr);
            assert!(!refused.status.success(), "{command} {path}");
            assert!(said.contains(path), "{command}: {said}");
        }
    }
}
