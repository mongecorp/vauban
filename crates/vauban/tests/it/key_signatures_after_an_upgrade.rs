//! On an install as the release before left it, `maintain` checks the signatures made with a key
//! against the keys trusts declare, those kept then as signed with a key and the bundles it could
//! not tell apart then.

use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use uuid::Uuid;
use vauban_provenance::domain::described;
use vauban_storage::contract::{BlobStore, Digest};

use crate::composition::store;
use crate::own_database::OwnDatabase;

const KEYED_BUNDLE: &[u8] = include_bytes!(
    "../../../contexts/provenance/vauban-provenance/tests/signatures/cosign3-keyed.sigstore.json"
);
const BUNDLE_KEY: &str = include_str!(
    "../../../contexts/provenance/vauban-provenance/tests/signatures/cosign3-keyed.pub"
);
const BUNDLED_IMAGE: &str =
    "sha256:7fa555fb8a3a271fef40686959029690d3d41b6a48c2d23106d69784d4aeb48c";

fn digest_of(content: &[u8]) -> Digest {
    let hex: String = Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}").parse().expect("a valid digest")
}

/// A repository of its own trusts the key the bundle was made with.
async fn the_bundle_s_key_is_trusted(pool: &PgPool) {
    sqlx::query(
        "INSERT INTO trust_policy (repository, version, signers, keys) VALUES ($1, 1, '[]', $2)",
    )
    .bind(Uuid::now_v7())
    .bind(vec![BUNDLE_KEY.to_owned()])
    .execute(pool)
    .await
    .expect("the trust is kept");
}

/// The keyed bundle, stored, and kept as the release before kept it, refused as `refusal`.
async fn kept_before_as(pool: &PgPool, refusal: &str) -> String {
    let document = digest_of(KEYED_BUNDLE);
    store()
        .put(&document, KEYED_BUNDLE)
        .await
        .expect("the bundle is stored");
    let signature = format!("sha256:{:0>64}", Uuid::now_v7().simple().to_string());
    sqlx::query(
        "INSERT INTO signature_fact
             (artefact_digest, signature_digest, bundle_digest, trusted_root, refusal, assurance)
         VALUES ($1, $2, $3, 'sha256:' || repeat('0', 64), $4, 'inclusion-proof')",
    )
    .bind(BUNDLED_IMAGE)
    .bind(&signature)
    .bind(document.to_string())
    .bind(refusal)
    .execute(pool)
    .await
    .expect("the signature is kept");
    signature
}

/// Whether `signature` was verified with the bundle's key; none while not checked against it.
async fn verified_with_the_bundle_s_key(pool: &PgPool, signature: &str) -> Option<bool> {
    sqlx::query_scalar(
        "SELECT is_verified FROM key_signature_fact
          WHERE artefact_digest = $1 AND signature_digest = $2 AND key_fingerprint = $3",
    )
    .bind(BUNDLED_IMAGE)
    .bind(signature)
    .bind(described(BUNDLE_KEY).expect("a usable key").fingerprint)
    .fetch_optional(pool)
    .await
    .expect("the checks are readable")
}

fn maintained(database: &OwnDatabase) {
    let maintained = database
        .vauban("maintain")
        .output()
        .expect("vauban maintain runs");
    assert!(maintained.status.success(), "{maintained:?}");
}

#[tokio::test]
async fn maintain_checks_a_signature_kept_as_made_with_a_key_against_a_key_already_declared() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    the_bundle_s_key_is_trusted(&pool).await;
    let signature = kept_before_as(&pool, "signed-with-a-key").await;

    maintained(&database);

    assert_eq!(
        verified_with_the_bundle_s_key(&pool, &signature).await,
        Some(true)
    );
}

#[tokio::test]
async fn maintain_tells_apart_a_bundle_made_with_a_key_kept_before_as_not_logged() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    the_bundle_s_key_is_trusted(&pool).await;
    let signature = kept_before_as(&pool, "not-in-the-log").await;

    maintained(&database);

    assert_eq!(
        verified_with_the_bundle_s_key(&pool, &signature).await,
        Some(true)
    );
}
