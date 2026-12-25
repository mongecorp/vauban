//! `vauban work` matches what it composes: an image ingested with a vulnerable package has its
//! finding within the ingest budget, without anyone asking (#69).

use std::process::{Child, Command};
use std::time::{Duration, Instant};

use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use vauban_intel::application::port::AdvisorySets;
use vauban_intel::domain::Advisory;
use vauban_intel::infrastructure::postgres::PostgresAdvisorySets;
use vauban_registry::contract::{ARTEFACT_INGESTED, ArtefactIngested};
use vauban_storage::contract::{BlobStore, Digest};
use vauban_storage::infrastructure::s3::{S3BlobStore, S3Settings};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const MATCHED_WITHIN: Duration = Duration::from_secs(60);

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

fn store_settings() -> [(&'static str, String); 5] {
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

fn store() -> S3BlobStore {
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

/// A Debian 12 layer whose dpkg database holds one package, named uniquely for this run.
fn debian_layer(package: &str) -> Vec<u8> {
    let status = format!("Package: {package}\nStatus: install ok installed\nVersion: 1.3\n");
    let os_release = b"ID=debian\nVERSION_ID=\"12\"\n";
    let mut builder = tar::Builder::new(Vec::new());
    for (path, content) in [
        ("var/lib/dpkg/status", status.as_bytes()),
        ("etc/os-release", os_release.as_slice()),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        header.set_path(path).expect("a valid path");
        header.set_cksum();
        builder
            .append(&header, content)
            .expect("appending to memory");
    }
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
    }))
    .expect("a JSON manifest")
}

async fn put(store: &S3BlobStore, content: &[u8]) -> Digest {
    let digest = digest_of(content);
    store
        .put(&digest, content)
        .await
        .expect("Garage from `just up` stores the blob");
    digest
}

async fn advisory_on(pool: &PgPool, package: &str) -> String {
    let id = format!("DSA-{}", uuid::Uuid::now_v7().simple());
    let json = format!(
        r#"{{ "id": "{id}", "modified": "2026-11-30T10:00:00Z",
              "affected": [{{ "package": {{ "ecosystem": "Debian:12", "name": "{package}" }},
                              "ranges": [{{ "type": "ECOSYSTEM",
                                            "events": [{{ "introduced": "0" }}, {{ "fixed": "1.3.1" }}] }}] }}] }}"#
    );
    let sets = PostgresAdvisorySets::new(pool.clone());
    let set = sets.open().await.expect("an advisory set opens");
    let advisory = Advisory::from_osv(json.as_bytes()).expect("an OSV record");
    sets.record(set, "Debian", &[advisory])
        .await
        .expect("the advisory is kept");
    sets.commit(set).await.expect("the set commits");
    id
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
    transaction.commit().await.expect("the transaction commits");
}

fn start_work() -> Running {
    Running(
        Command::new(env!("CARGO_BIN_EXE_vauban"))
            .arg("work")
            .env("VAUBAN_LISTEN", "127.0.0.1:0")
            .env("DATABASE_URL", setting("DATABASE_URL", LOCAL_DATABASE))
            .envs(store_settings())
            .spawn()
            .expect("the vauban binary starts"),
    )
}

/// The events the budget's ingest published about `digest`, delivered or not.
async fn events_about(pool: &PgPool, digest: &Digest) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM outbox WHERE payload->>'digest' = $1 OR payload->'artefacts' ? $1",
    )
    .bind(digest.to_string())
    .fetch_one(pool)
    .await
    .expect("the outbox is readable")
}

async fn events_taken_out(pool: &PgPool, digest: &Digest) {
    sqlx::query("DELETE FROM outbox WHERE payload->>'digest' = $1 OR payload->'artefacts' ? $1")
        .bind(digest.to_string())
        .execute(pool)
        .await
        .expect("the budget's events are taken out");
}

async fn advisories_found(pool: &PgPool, digest: &Digest) -> Vec<String> {
    let started = Instant::now();
    loop {
        let found: Vec<String> =
            sqlx::query_scalar("SELECT advisory_id FROM finding WHERE artefact_digest = $1")
                .bind(digest.to_string())
                .fetch_all(pool)
                .await
                .expect("findings are readable");
        if !found.is_empty() || started.elapsed() > MATCHED_WITHIN {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test]
async fn an_ingested_image_has_its_findings_within_the_ingest_budget() {
    let pool = PgPool::connect(&setting("DATABASE_URL", LOCAL_DATABASE))
        .await
        .expect("the migrated database");
    let package = format!("zlib-{}", uuid::Uuid::now_v7().simple());
    let advisory = advisory_on(&pool, &package).await;
    let store = store();
    let layer = debian_layer(&package);
    let layer_digest = put(&store, &layer).await;
    let manifest = put(&store, &image_manifest(&layer_digest, layer.len())).await;
    ingest(&pool, &manifest).await;
    let work = start_work();
    let found = advisories_found(&pool, &manifest).await;
    drop(work);
    events_taken_out(&pool, &manifest).await;

    assert_eq!(found, vec![advisory]);
    assert_eq!(events_about(&pool, &manifest).await, 0);
}
