//! A signature held before Vauban read signatures when they were pushed is read by `maintain`
//! without a new push: one cosign 2 stored under its image's tag, and a bundle attached as a
//! referrer. It is read once, then once more a day later for what an older `work` still running
//! beside the upgrade passed over.

use serde_json::json;
use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use uuid::Uuid;
use vauban_storage::contract::{BlobStore, Digest};

use crate::composition::{store, store_settings};
use crate::own_database::OwnDatabase;

const IMAGE_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const BUNDLE_MEDIA_TYPE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";
const BUNDLE: &[u8] = include_bytes!(
    "../../../contexts/provenance/vauban-provenance/tests/signatures/cosign-keyless.sigstore.json"
);
const SIGNED_IMAGE: &str =
    "sha256:c0a27beac000421ab241a3e6e5a26e2abf4a1b33b984303f32712903a120b9d5";
/// cosign's v2.4.1 release, as cosign 2 signed it under its tag.
const TAG_SIGNATURES: &[u8] = include_bytes!(
    "../../../contexts/provenance/vauban-provenance/tests/signatures/cosign2-tag-signature.manifest.json"
);
const TAG_PAYLOAD: &[u8] = include_bytes!(
    "../../../contexts/provenance/vauban-provenance/tests/signatures/cosign2-tag-signature.payload.json"
);
const IMAGE_SIGNED_UNDER_ITS_TAG: &str =
    "sha256:b03690aa52bfe94054187142fba24dc54137650682810633901767d8a3e15b31";

const ALGORITHMS_KEPT: &str =
    include_str!("../../../../migrations/20270128119100_signature_algorithms.sql");

fn digest_of(content: &[u8]) -> Digest {
    let hex: String = Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}").parse().expect("a valid digest")
}

/// Holds `content` in the store, and as a manifest of `library/app`; answers its artefact id.
async fn held_manifest(pool: &PgPool, content: &[u8]) -> Uuid {
    let digest = digest_of(content);
    store()
        .put(&digest, content)
        .await
        .expect("the manifest is stored");
    let artefact = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO repository (id, name, kind, ecosystem)
         VALUES ('00000000-0000-0000-0000-000000000001', 'library/app', 'local', 'oci')
         ON CONFLICT DO NOTHING",
    )
    .execute(pool)
    .await
    .expect("the repository is kept");
    sqlx::query("INSERT INTO artefact (id, digest) VALUES ($1, $2)")
        .bind(artefact)
        .bind(digest.to_string())
        .execute(pool)
        .await
        .expect("the artefact is kept");
    sqlx::query(
        "INSERT INTO manifest (repository_id, artefact_id, media_type)
         VALUES ('00000000-0000-0000-0000-000000000001', $1, $2)",
    )
    .bind(artefact)
    .bind(IMAGE_MANIFEST)
    .execute(pool)
    .await
    .expect("the manifest is kept");
    artefact
}

/// cosign 2's signatures of its own release, pushed under the release's tag by a Vauban that
/// did not read them.
async fn signed_under_its_tag(pool: &PgPool) {
    store()
        .put(&digest_of(TAG_PAYLOAD), TAG_PAYLOAD)
        .await
        .expect("the payload is stored");
    let manifest = held_manifest(pool, TAG_SIGNATURES).await;
    sqlx::query(
        "INSERT INTO tag_move (id, repository_id, tag, artefact_id)
         VALUES ($1, '00000000-0000-0000-0000-000000000001', $2, $3)",
    )
    .bind(Uuid::now_v7())
    .bind(format!(
        "{}.sig",
        IMAGE_SIGNED_UNDER_ITS_TAG.replace(':', "-")
    ))
    .bind(manifest)
    .execute(pool)
    .await
    .expect("the tag is kept");
}

/// A keyless signature bundle, attached as a referrer by a Vauban that did not read it.
async fn signed_by_a_referrer(pool: &PgPool) {
    let bundle = digest_of(BUNDLE);
    store()
        .put(&bundle, BUNDLE)
        .await
        .expect("the bundle is stored");
    let referrer = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": IMAGE_MANIFEST,
        "artifactType": BUNDLE_MEDIA_TYPE,
        "config": { "mediaType": "application/vnd.oci.empty.v1+json",
                    "digest": "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
                    "size": 2 },
        "layers": [{ "mediaType": BUNDLE_MEDIA_TYPE, "digest": bundle.to_string(),
                     "size": BUNDLE.len() }],
        "subject": { "mediaType": IMAGE_MANIFEST, "digest": SIGNED_IMAGE, "size": 1 },
    }))
    .expect("a JSON manifest");
    let manifest = held_manifest(pool, &referrer).await;
    sqlx::query(
        "INSERT INTO referrer
             (repository_id, subject_digest, artefact_id, media_type, size, artifact_type)
         VALUES ('00000000-0000-0000-0000-000000000001', $1, $2, $3, $4, $5)",
    )
    .bind(SIGNED_IMAGE)
    .bind(manifest)
    .bind(IMAGE_MANIFEST)
    .bind(i64::try_from(referrer.len()).expect("a small manifest"))
    .bind(BUNDLE_MEDIA_TYPE)
    .execute(pool)
    .await
    .expect("the referrer is kept");
}

fn maintained(database: &OwnDatabase) {
    let maintained = database
        .vauban("maintain")
        .envs(store_settings())
        .output()
        .expect("the vauban binary runs");
    assert!(maintained.status.success(), "{maintained:?}");
}

/// How many signatures are kept of `image`, and whether it is to be judged again.
async fn read_of(pool: &PgPool, image: &str) -> (i64, bool) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM signature_fact WHERE artefact_digest = $1),
                EXISTS (SELECT 1 FROM provenance_recorded WHERE artefact_digest = $1)",
    )
    .bind(image)
    .fetch_one(pool)
    .await
    .expect("the facts are readable")
}

#[tokio::test]
async fn maintain_reads_the_signatures_cosign_2_stored_under_an_image_s_tag_before() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    signed_under_its_tag(&pool).await;

    maintained(&database);

    assert_eq!(read_of(&pool, IMAGE_SIGNED_UNDER_ITS_TAG).await, (2, true));
}

#[tokio::test]
async fn maintain_reads_a_signature_attached_as_a_referrer_before() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    signed_by_a_referrer(&pool).await;

    maintained(&database);

    assert_eq!(read_of(&pool, SIGNED_IMAGE).await, (1, true));
}

#[tokio::test]
async fn maintain_reads_a_day_later_what_an_older_work_passed_over_after_the_first_pass() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    maintained(&database);
    signed_by_a_referrer(&pool).await;
    maintained(&database);
    let within_the_day = read_of(&pool, SIGNED_IMAGE).await.0;
    database
        .as_superuser("UPDATE vauban.attached_reading SET began_at = now() - interval '25 hours'")
        .await;

    maintained(&database);

    assert_eq!(
        (within_the_day, read_of(&pool, SIGNED_IMAGE).await.0),
        (0, 1)
    );
}

#[tokio::test]
async fn maintain_gives_a_signature_a_release_before_kept_its_algorithms_after_the_upgrade() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    signed_by_a_referrer(&pool).await;
    maintained(&database);
    let upgrade = format!(
        "SET search_path = vauban;
         ALTER TABLE signature_fact DROP COLUMN key_algorithm, DROP COLUMN log_algorithm;
         ALTER TABLE provenance_claim DROP COLUMN key_algorithm, DROP COLUMN log_algorithm;
         ALTER TABLE key_signature_fact DROP COLUMN key_algorithm;
         {ALGORITHMS_KEPT}"
    );
    database.as_superuser(&upgrade).await;

    maintained(&database);

    let algorithms: (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT key_algorithm, log_algorithm FROM signature_fact WHERE artefact_digest = $1",
    )
    .bind(SIGNED_IMAGE)
    .fetch_one(&pool)
    .await
    .expect("the facts are readable");
    let p256 = || Some("ecdsa-p256".to_owned());
    assert_eq!(algorithms, (p256(), p256()));
}

#[tokio::test]
async fn maintain_reads_what_was_held_before_once_within_a_day() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    signed_by_a_referrer(&pool).await;
    maintained(&database);
    database
        .as_superuser("DELETE FROM vauban.signature_fact")
        .await;

    maintained(&database);

    assert_eq!(read_of(&pool, SIGNED_IMAGE).await.0, 0);
}

#[tokio::test]
async fn an_image_with_nothing_attached_keeps_no_signature() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    held_manifest(&pool, br#"{"schemaVersion":2,"layers":[]}"#).await;

    maintained(&database);

    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM signature_fact")
            .fetch_one(&pool)
            .await
            .expect("the facts are readable"),
        0
    );
}
