//! `vauban work` composes what the registry ingests: an image whose layers sit in the durable
//! store has its composition recorded once its `artefact.ingested` is delivered, and
//! its canonical SBOM listed among its referrers.

use std::process::{Child, Command};

use crate::shown_on_failure::shown_on_failure;
use crate::unaccounted::Unaccounted;
use std::time::{Duration, Instant};

use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use vauban_composition::contract::{
    ArtefactCompositions, COMPOSITION_RECORDED, CompositionQuality,
};
use vauban_composition::infrastructure::PostgresCompositionRecords;
use vauban_identity_contract::PrincipalId;
use vauban_registry::application::declare_repositories;
use vauban_registry::application::port::Manifests;
use vauban_registry::contract::{ARTEFACT_INGESTED, ArtefactIngested};
use vauban_registry::domain::{PushedManifest, Referrer, RepositoryName};
use vauban_registry::infrastructure::postgres::{PostgresManifests, PostgresRepositories};
use vauban_storage::contract::{BlobStore, Digest};
use vauban_storage::infrastructure::custody::Custody;
use vauban_storage::infrastructure::s3::{S3BlobStore, S3Settings};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const RECORDED_WITHIN: Duration = Duration::from_secs(60);
const CYCLONEDX: &str = "application/vnd.cyclonedx+json";

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = Command::new("kill")
            .args(["-TERM", &self.0.id().to_string()])
            .status();
        let _ = self.0.wait();
    }
}

fn setting(name: &str, local: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| local.to_owned())
}

/// Garage from `just up`, as the justfile configures it.
pub(crate) fn store_settings() -> [(&'static str, String); 5] {
    [
        ("VAUBAN_S3_ENDPOINT", "http://localhost:9000"),
        ("VAUBAN_S3_REGION", "garage"),
        ("VAUBAN_S3_BUCKET", "vauban"),
        ("VAUBAN_S3_ACCESS_KEY_ID", "GK00000000000000000000000a"),
        (
            "VAUBAN_S3_SECRET_ACCESS_KEY",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
    ]
    .map(|(name, local)| (name, setting(name, local)))
}

pub(crate) fn store() -> S3BlobStore {
    let [endpoint, region, bucket, access_key_id, secret_access_key] =
        store_settings().map(|(_, value)| value);
    S3BlobStore::connect(S3Settings {
        endpoint,
        region,
        bucket,
        access_key_id,
        secret_access_key,
    })
}

fn digest_of(content: &[u8]) -> Digest {
    let hex: String = Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}").parse().expect("a valid digest")
}

fn dpkg_layer() -> Vec<u8> {
    layer_of(
        "var/lib/dpkg/status",
        b"Package: zlib1g\nStatus: install ok installed\nVersion: 1.3\n",
    )
}

fn layer_of(path: &str, status: &[u8]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(status.len() as u64);
    header.set_mode(0o644);
    header.set_path(path).expect("a valid path");
    header.set_cksum();
    builder
        .append(&header, status)
        .expect("appending to memory");
    builder.into_inner().expect("finishing the archive")
}

fn image_manifest(layer: &Digest, size: usize) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": layer.to_string(),
            "size": size,
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": layer.to_string(),
            "size": size,
        }],
        "annotations": {"test": uuid::Uuid::now_v7().to_string()},
    }))
    .expect("a JSON manifest")
}

async fn put(store: &impl BlobStore, content: &[u8]) -> Digest {
    let digest = digest_of(content);
    store
        .put(&digest, content)
        .await
        .expect("Garage from `just up` stores the blob");
    digest
}

async fn ingest(pool: &PgPool, digest: &Digest) {
    let mut transaction = pool.begin().await.expect("a transaction opens");
    let ingested = ArtefactIngested {
        repository: "library/debian".to_owned(),
        digest: digest.to_string(),
        media_type: "application/vnd.oci.image.manifest.v1+json".to_owned(),
        pushed_by: None,
        is_pulled_through: false,
        held_as: None,
    };
    vauban_outbox::enqueue(&mut transaction, ARTEFACT_INGESTED, &ingested)
        .await
        .expect("the event is enqueued");
    sqlx::query(
        "UPDATE outbox SET available_at = '-infinity'
         WHERE topic = $1 AND payload->>'digest' = $2",
    )
    .bind(ARTEFACT_INGESTED)
    .bind(digest.to_string())
    .execute(&mut *transaction)
    .await
    .expect("the event is due before any other test's");
    transaction.commit().await.expect("the transaction commits");
}

async fn due_first(pool: &PgPool, topic: &str, digest: &Digest) {
    sqlx::query(
        "WITH due AS (
             UPDATE outbox SET available_at = '-infinity'
             WHERE topic = $1 AND payload->>'digest' = $2 RETURNING id
         )
         UPDATE outbox_delivery SET available_at = '-infinity'
         WHERE event_id IN (SELECT id FROM due) AND attempts = 0",
    )
    .bind(topic)
    .bind(digest.to_string())
    .execute(pool)
    .await
    .expect("the event is due before any other test's");
}

/// Declares a repository and records `manifest` into it as a push does, `artefact.ingested`
/// included.
async fn pushed(pool: &PgPool, manifest: &Digest, layer: &Digest) -> RepositoryName {
    let repository: RepositoryName = format!("sbom/{}", uuid::Uuid::now_v7().simple())
        .parse()
        .expect("a valid repository name");
    let declaration = repository.to_string().parse().expect("a valid declaration");
    declare_repositories(
        &PostgresRepositories::new(pool.clone()),
        &Unaccounted,
        &[declaration],
    )
    .await
    .expect("the repository is declared");
    let pushed = PushedManifest {
        lists: Vec::new(),
        repository: repository.clone(),
        digest: manifest.clone(),
        media_type: "application/vnd.oci.image.manifest.v1+json".to_owned(),
        tag: None,
        subject: None::<(Digest, Referrer)>,
        references: vec![layer.clone()],
        has_attachments_to_ask: false,
        is_pulled_through: false,
        pushed_by: PrincipalId::SYSTEM,
    };
    PostgresManifests::new(pool.clone())
        .record(&pushed)
        .await
        .expect("the manifest is recorded");
    due_first(pool, ARTEFACT_INGESTED, manifest).await;
    repository
}

async fn listed_sbom(pool: &PgPool, repository: &RepositoryName, subject: &Digest) -> Digest {
    let manifests = PostgresManifests::new(pool.clone());
    let started = Instant::now();
    loop {
        due_first(pool, COMPOSITION_RECORDED, subject).await;
        let referrers = manifests
            .referrers(repository, subject, Some(CYCLONEDX))
            .await
            .expect("the referrers are readable");
        match referrers.first() {
            Some(sbom) => return sbom.digest.clone(),
            None if started.elapsed() < RECORDED_WITHIN => {
                tokio::time::sleep(Duration::from_millis(200)).await
            }
            None => panic!("no SBOM listed for {subject} within {RECORDED_WITHIN:?}"),
        }
    }
}

fn start_work() -> Running {
    Running(
        Command::new(env!("CARGO_BIN_EXE_vauban"))
            .arg("work")
            .env("VAUBAN_LISTEN", "127.0.0.1:0")
            .env("DATABASE_URL", setting("DATABASE_URL", LOCAL_DATABASE))
            .envs(store_settings())
            .stdout(shown_on_failure())
            .stderr(shown_on_failure())
            .spawn()
            .expect("the vauban binary starts"),
    )
}

async fn recorded_quality(pool: &PgPool, digest: &Digest) -> CompositionQuality {
    let compositions = PostgresCompositionRecords::new(pool.clone());
    let started = Instant::now();
    loop {
        let quality = compositions
            .quality(&digest.to_string())
            .await
            .expect("the read model is readable");
        match quality {
            Some(quality) => return quality,
            None if started.elapsed() < RECORDED_WITHIN => {
                tokio::time::sleep(Duration::from_millis(200)).await
            }
            None => panic!("no composition recorded for {digest} within {RECORDED_WITHIN:?}"),
        }
    }
}

#[tokio::test]
async fn work_records_the_composition_of_an_ingested_image() {
    let pool = PgPool::connect(&setting("DATABASE_URL", LOCAL_DATABASE))
        .await
        .expect("the migrated database `just up` starts");
    let store = store();
    let layer = dpkg_layer();
    let layer_digest = put(&store, &layer).await;
    let manifest = put(&store, &image_manifest(&layer_digest, layer.len())).await;
    ingest(&pool, &manifest).await;

    let _work = start_work();

    assert_eq!(
        recorded_quality(&pool, &manifest).await,
        CompositionQuality::Complete
    );
}

#[tokio::test]
async fn work_records_the_composition_of_an_image_whatever_its_config_declares() {
    let pool = PgPool::connect(&setting("DATABASE_URL", LOCAL_DATABASE))
        .await
        .expect("the migrated database `just up` starts");
    let store = store();
    let layer = dpkg_layer();
    let layer_digest = put(&store, &layer).await;
    let config =
        br#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}"#;
    let config_digest = put(&store, config).await;
    let manifest = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.example.settings+json",
            "digest": config_digest.to_string(),
            "size": config.len(),
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": layer_digest.to_string(),
            "size": layer.len(),
        }],
        "annotations": {"test": uuid::Uuid::now_v7().to_string()},
    }))
    .expect("a JSON manifest");
    let manifest = put(&store, &manifest).await;
    ingest(&pool, &manifest).await;

    let _work = start_work();

    assert_eq!(
        recorded_quality(&pool, &manifest).await,
        CompositionQuality::Complete
    );
}

#[tokio::test]
async fn work_lists_the_canonical_sbom_of_a_pushed_image_among_its_referrers() {
    let pool = PgPool::connect(&setting("DATABASE_URL", LOCAL_DATABASE))
        .await
        .expect("the migrated database `just up` starts");
    let store = Custody::new(store(), pool.clone());
    let layer = dpkg_layer();
    let layer_digest = put(&store, &layer).await;
    let manifest = put(&store, &image_manifest(&layer_digest, layer.len())).await;
    let repository = pushed(&pool, &manifest, &layer_digest).await;

    let _work = start_work();

    let sbom = listed_sbom(&pool, &repository, &manifest).await;
    assert!(
        store
            .exists(&sbom)
            .await
            .expect("Garage from `just up` answers")
    );
}

#[tokio::test]
async fn work_lists_an_sbom_even_for_an_image_of_unknown_composition() {
    let pool = PgPool::connect(&setting("DATABASE_URL", LOCAL_DATABASE))
        .await
        .expect("the migrated database `just up` starts");
    let store = Custody::new(store(), pool.clone());
    let layer = layer_of("hello", uuid::Uuid::now_v7().as_bytes());
    let layer_digest = put(&store, &layer).await;
    let manifest = put(&store, &image_manifest(&layer_digest, layer.len())).await;
    let repository = pushed(&pool, &manifest, &layer_digest).await;

    let _work = start_work();

    listed_sbom(&pool, &repository, &manifest).await;
}
