//! An npm package's findings: its tarball composed by `work`, an OSV npm advisory imported by
//! `maintain`, matched by npm's version precedence against the package and what it bundles.

use std::io::Write;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::write::GzEncoder;
use sha2::{Digest as _, Sha256};
use sqlx::{Connection, PgConnection, PgPool};
use uuid::Uuid;
use vauban_composition::contract::ArtefactCompositions;
use vauban_composition::infrastructure::PostgresCompositionRecords;
use vauban_registry::contract::{ARTEFACT_INGESTED, ArtefactIngested, NPM_TARBALL};
use vauban_storage::contract::{BlobStore, Digest};
use vauban_storage::infrastructure::s3::{S3BlobStore, S3Settings};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const RECORDED_WITHIN: Duration = Duration::from_secs(60);
/// The key every spec that syncs feeds locks: the install keeps one open advisory set for all.
const SYNCING_FEEDS: i64 = 0xFEED;

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = Command::new("kill").arg(self.0.id().to_string()).status();
        let _ = self.0.wait();
    }
}

fn setting(name: &str, local: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| local.to_owned())
}

/// Garage from `just up`, as the justfile configures it.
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

async fn pool() -> PgPool {
    PgPool::connect(&setting("DATABASE_URL", LOCAL_DATABASE))
        .await
        .expect("the migrated database `just up` starts")
}

fn digest_of(content: &[u8]) -> Digest {
    let hex: String = Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}").parse().expect("a valid digest")
}

/// An npm tarball, gzipped as npm packs it, holding `files` by their path.
fn tarball(files: &[(&str, String)]) -> Vec<u8> {
    let mut builder = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    for (path, contents) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(contents.len() as u64);
        header.set_mode(0o644);
        header.set_path(path).expect("a valid path");
        header.set_cksum();
        builder
            .append(&header, contents.as_bytes())
            .expect("appending to memory");
    }
    builder
        .into_inner()
        .expect("finishing the archive")
        .finish()
        .expect("finishing the gzip stream")
}

/// `@<scope>/pad@1.0.0`, bundling `<dependency>` at `version`, composed by `work`: answers its
/// digest.
async fn composed_tarball(pool: &PgPool, scope: &str, dependency: &str, version: &str) -> Digest {
    let tarball = tarball(&[
        (
            "package/package.json",
            format!(
                r#"{{"name":"@{scope}/pad","version":"1.0.0","bundleDependencies":["{dependency}"]}}"#
            ),
        ),
        (
            &format!("package/node_modules/{dependency}/package.json"),
            format!(r#"{{"name":"{dependency}","version":"{version}"}}"#),
        ),
    ]);
    let digest = digest_of(&tarball);
    store()
        .put(&digest, tarball.as_slice())
        .await
        .expect("Garage from `just up` stores the tarball");
    let mut transaction = pool.begin().await.expect("a transaction opens");
    let ingested = ArtefactIngested {
        repository: format!("npm/{}", Uuid::now_v7().simple()),
        digest: digest.to_string(),
        media_type: NPM_TARBALL.to_owned(),
        pushed_by: None,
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
    let _work = Running(
        Command::new(env!("CARGO_BIN_EXE_vauban"))
            .arg("work")
            .env("VAUBAN_LISTEN", "127.0.0.1:0")
            .env("DATABASE_URL", setting("DATABASE_URL", LOCAL_DATABASE))
            .envs(store_settings())
            .spawn()
            .expect("the vauban binary starts"),
    );
    let compositions = PostgresCompositionRecords::new(pool.clone());
    let started = Instant::now();
    while compositions
        .quality(&digest.to_string())
        .await
        .expect("the read model is readable")
        .is_none()
    {
        assert!(
            started.elapsed() < RECORDED_WITHIN,
            "no composition recorded for {digest}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    digest
}

/// An OSV npm advisory `id` on `package`, affecting every version below `fixed`.
fn advisory(id: &str, package: &str, fixed: &str) -> String {
    format!(
        r#"{{ "id": "{id}", "modified": "2026-11-30T10:00:00Z",
              "affected": [{{ "package": {{ "ecosystem": "npm", "name": "{package}" }},
                              "ranges": [{{ "type": "SEMVER",
                                            "events": [{{ "introduced": "0" }}, {{ "fixed": "{fixed}" }}] }}] }}] }}"#
    )
}

/// `maintain` importing `records` as the OSV `feed` publishes them, then matching them: what it
/// printed.
fn maintained_with(feed: &str, records: &[String]) -> String {
    let root = tempfile::tempdir().expect("a temporary directory");
    std::fs::create_dir(root.path().join(feed)).expect("a feed directory");
    let file = std::fs::File::create(root.path().join(feed).join("all.zip")).expect("an archive");
    let mut archive = zip::ZipWriter::new(file);
    for (index, record) in records.iter().enumerate() {
        archive
            .start_file(
                format!("record-{index}.json"),
                zip::write::SimpleFileOptions::default(),
            )
            .expect("an entry");
        archive.write_all(record.as_bytes()).expect("a record");
    }
    archive.finish().expect("a finished archive");
    let maintained = Command::new(env!("CARGO_BIN_EXE_vauban"))
        .arg("maintain")
        .env("DATABASE_URL", setting("DATABASE_URL", LOCAL_DATABASE))
        .env("VAUBAN_ADVISORY_FEEDS", feed)
        .env("VAUBAN_ADVISORY_MIRROR", root.path())
        .envs(store_settings())
        .output()
        .expect("vauban maintain runs");
    assert!(maintained.status.success(), "{maintained:?}");
    String::from_utf8_lossy(&maintained.stdout).into_owned()
}

/// A session holding the feed sync to this spec alone, until it is dropped.
async fn syncing_alone() -> PgConnection {
    let mut session = PgConnection::connect(&setting("DATABASE_URL", LOCAL_DATABASE))
        .await
        .expect("the migrated database");
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(SYNCING_FEEDS)
        .execute(&mut session)
        .await
        .expect("the feed sync is locked");
    session
}

/// The (advisory, component) pairs found in `artefact`, sorted.
async fn findings_of(pool: &PgPool, artefact: &Digest) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = sqlx::query_as(
        "SELECT advisory_id, component_purl FROM finding WHERE artefact_digest = $1",
    )
    .bind(artefact.to_string())
    .fetch_all(pool)
    .await
    .expect("findings are readable");
    found.sort();
    found
}

/// A scope and a dependency name no other spec uses.
fn unique_names() -> (String, String) {
    (
        format!("acme{}", Uuid::now_v7().simple()),
        format!("dep-{}", Uuid::now_v7().simple()),
    )
}

fn feed() -> String {
    format!("test-{}", Uuid::now_v7().simple())
}

#[tokio::test]
async fn a_scoped_package_is_matched_under_the_percent_encoded_purl_composition_writes() {
    let _syncing = syncing_alone().await;
    let pool = pool().await;
    let (scope, dependency) = unique_names();
    let tarball = composed_tarball(&pool, &scope, &dependency, "1.0.0").await;

    maintained_with(
        &feed(),
        &[advisory("GHSA-root", &format!("@{scope}/pad"), "2.0.0")],
    );

    assert_eq!(
        findings_of(&pool, &tarball).await,
        [(
            "GHSA-root".to_owned(),
            format!("pkg:npm/%40{scope}/pad@1.0.0")
        )]
    );
}

#[tokio::test]
async fn a_dependency_the_tarball_bundles_is_matched() {
    let _syncing = syncing_alone().await;
    let pool = pool().await;
    let (scope, dependency) = unique_names();
    let tarball = composed_tarball(&pool, &scope, &dependency, "1.0.0").await;

    maintained_with(&feed(), &[advisory("GHSA-bundled", &dependency, "1.0.1")]);

    assert_eq!(
        findings_of(&pool, &tarball).await,
        [(
            "GHSA-bundled".to_owned(),
            format!("pkg:npm/{dependency}@1.0.0")
        )]
    );
}

#[tokio::test]
async fn a_prerelease_below_the_fix_is_affected_by_osv_semver_precedence_not_npm_range_rules() {
    let _syncing = syncing_alone().await;
    let pool = pool().await;
    let (scope, dependency) = unique_names();
    let tarball = composed_tarball(&pool, &scope, &dependency, "1.0.1-rc.1").await;

    maintained_with(
        &feed(),
        &[
            advisory("GHSA-fixed-at-the-release", &dependency, "1.0.1"),
            advisory("GHSA-fixed-before", &dependency, "1.0.0"),
        ],
    );

    assert_eq!(
        findings_of(&pool, &tarball).await,
        [(
            "GHSA-fixed-at-the-release".to_owned(),
            format!("pkg:npm/{dependency}@1.0.1-rc.1")
        )]
    );
}

#[tokio::test]
async fn a_rebuild_finds_in_an_npm_tarball_what_the_incremental_match_found() {
    let _syncing = syncing_alone().await;
    let pool = pool().await;
    let (scope, dependency) = unique_names();
    let tarball = composed_tarball(&pool, &scope, &dependency, "1.0.1-rc.1").await;
    let feed = feed();
    let records = [
        advisory("GHSA-root", &format!("@{scope}/pad"), "2.0.0"),
        advisory("GHSA-bundled", &dependency, "1.0.1"),
    ];
    maintained_with(&feed, &records);
    let incremental = findings_of(&pool, &tarball).await;
    assert_eq!(
        incremental,
        [
            (
                "GHSA-bundled".to_owned(),
                format!("pkg:npm/{dependency}@1.0.1-rc.1")
            ),
            (
                "GHSA-root".to_owned(),
                format!("pkg:npm/%40{scope}/pad@1.0.0")
            ),
        ]
    );
    sqlx::query("INSERT INTO findings_rebuild DEFAULT VALUES")
        .execute(
            &PgPool::connect(&setting(
                "VAUBAN_MIGRATION_DATABASE_URL",
                "postgres://vauban_migration:migration_pw@localhost:5432/vauban",
            ))
            .await
            .expect("the migration role connects"),
        )
        .await
        .expect("a rebuild is requested");

    let rebuilding = maintained_with(&feed, &records);

    assert!(
        rebuilding.contains("vauban maintain: findings rebuilt"),
        "{rebuilding}"
    );
    assert_eq!(findings_of(&pool, &tarball).await, incremental);
}
