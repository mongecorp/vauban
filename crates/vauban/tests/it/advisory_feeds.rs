use std::io::Write;
use std::process::Command;

use sqlx::{Connection, PgConnection, PgPool};
use uuid::Uuid;
use vauban_composition::application::port::CompositionRecords;
use vauban_composition::contract::{CompositionQuality, Licence};
use vauban_composition::domain::{
    Component, Composition, IMAGE_MANIFESTS, Occurrence, PackageType,
};
use vauban_composition::infrastructure::PostgresCompositionRecords;
use vauban_storage::contract::Digest;

use crate::own_database::OwnDatabase;
use crate::shown_on_failure::shown_on_failure;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned())
}

/// The key every spec that syncs feeds locks: the install keeps one open advisory set for all.
const SYNCING_FEEDS: i64 = 0xFEED;

/// A session holding the feed sync to this spec alone, until it is dropped.
async fn syncing_alone() -> PgConnection {
    let mut session = PgConnection::connect(&database_url())
        .await
        .expect("the migrated database");
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(SYNCING_FEEDS)
        .execute(&mut session)
        .await
        .expect("the feed sync is locked");
    session
}

/// A bundle laid out as OSV publishes it, holding one record for `feed`.
fn bundle_for(feed: &str, advisory: &str) -> tempfile::TempDir {
    bundle_holding(
        feed,
        &format!(r#"{{ "id": "{advisory}", "modified": "2026-11-30T10:00:00Z", "affected": [] }}"#),
    )
}

/// The same, holding `record` as it is written.
fn bundle_holding(feed: &str, record: &str) -> tempfile::TempDir {
    let root = tempfile::tempdir().expect("a temporary directory");
    std::fs::create_dir(root.path().join(feed)).expect("a feed directory");
    let file = std::fs::File::create(root.path().join(feed).join("all.zip")).expect("an archive");
    let mut archive = zip::ZipWriter::new(file);
    archive
        .start_file("record.json", zip::write::SimpleFileOptions::default())
        .expect("an entry");
    archive.write_all(record.as_bytes()).expect("a record");
    archive.finish().expect("a finished archive");
    root
}

/// Serves the files of `bundle` over HTTP, as OSV serves its data.
async fn serving(bundle: std::path::PathBuf) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a loopback port");
    let address = listener.local_addr().expect("a bound address");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut request = vec![0; 4096];
            let read = stream.read(&mut request).await.unwrap_or(0);
            let request = String::from_utf8_lossy(&request[..read]).to_string();
            let path = request
                .split(' ')
                .nth(1)
                .unwrap_or("/")
                .trim_start_matches('/')
                .to_owned();
            let response = match std::fs::read(bundle.join(path)) {
                Ok(body) => [
                    format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len())
                        .into_bytes(),
                    body,
                ]
                .concat(),
                Err(_) => b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n".to_vec(),
            };
            let _ = stream.write_all(&response).await;
        }
    });
    format!("http://{address}")
}

async fn advisory_kept_for(feed: &str) -> Option<String> {
    let pool = PgPool::connect(&database_url())
        .await
        .expect("the migrated database");
    sqlx::query_scalar("SELECT id FROM advisory WHERE feed = $1")
        .bind(feed)
        .fetch_optional(&pool)
        .await
        .expect("advisories are readable")
}

#[tokio::test]
async fn maintain_downloads_the_configured_feeds_before_importing_them() {
    let _syncing = syncing_alone().await;
    let feed = format!("test-{}", Uuid::now_v7().simple());
    let advisory = format!("OSV-{}", Uuid::now_v7().simple());
    let published = bundle_for(&feed, &advisory);
    let source = serving(published.path().to_path_buf()).await;
    let downloaded = tempfile::tempdir().expect("a temporary directory");

    tokio::process::Command::new(env!("CARGO_BIN_EXE_vauban"))
        .arg("maintain")
        .env("DATABASE_URL", database_url())
        .env("VAUBAN_ADVISORY_FEEDS", &feed)
        .env("VAUBAN_ADVISORY_SOURCE", source)
        .env("VAUBAN_ADVISORY_MIRROR", downloaded.path())
        .stdout(shown_on_failure())
        .stderr(shown_on_failure())
        .status()
        .await
        .expect("vauban maintain runs");

    assert_eq!(advisory_kept_for(&feed).await, Some(advisory));
}

#[tokio::test]
async fn maintain_imports_the_configured_feeds_from_the_mirror_bundle() {
    let _syncing = syncing_alone().await;
    let feed = format!("test-{}", Uuid::now_v7().simple());
    let advisory = format!("OSV-{}", Uuid::now_v7().simple());
    let bundle = bundle_for(&feed, &advisory);

    Command::new(env!("CARGO_BIN_EXE_vauban"))
        .arg("maintain")
        .env("DATABASE_URL", database_url())
        .env("VAUBAN_ADVISORY_FEEDS", &feed)
        .env("VAUBAN_ADVISORY_MIRROR", bundle.path())
        .stdout(shown_on_failure())
        .stderr(shown_on_failure())
        .status()
        .expect("vauban maintain runs");

    let pool = PgPool::connect(&database_url())
        .await
        .expect("the migrated database");
    let kept: Option<String> = sqlx::query_scalar("SELECT id FROM advisory WHERE feed = $1")
        .bind(&feed)
        .fetch_optional(&pool)
        .await
        .expect("advisories are readable");
    assert_eq!(kept, Some(advisory));
}

/// An artefact composition recorded holding the npm package `package` at 1.0.0.
async fn recorded_holding(pool: &PgPool, package: &str) -> String {
    let digest = |seed: Uuid| -> Digest {
        format!("sha256:{:0>64}", seed.simple().to_string())
            .parse()
            .expect("a well-formed digest")
    };
    let artefact = digest(Uuid::now_v7());
    let composition = Composition {
        quality: CompositionQuality::Complete,
        occurrences: vec![Occurrence {
            component: Component {
                package_type: PackageType::Npm,
                namespace: None,
                name: package.to_owned(),
                version: "1.0.0".to_owned(),
                architecture: None,
                distro: None,
                licence: Licence::Undetermined,
                source: None,
            },
            path: format!("/app/node_modules/{package}/package.json"),
            layer: digest(Uuid::now_v7()),
        }],
    };
    PostgresCompositionRecords::new(pool.clone())
        .record(
            "team/app",
            IMAGE_MANIFESTS[0],
            &artefact,
            &composition,
            None,
        )
        .await
        .expect("the composition is recorded");
    artefact.to_string()
}

#[tokio::test]
async fn maintain_matches_an_imported_advisory_against_the_artefacts_already_recorded() {
    let _syncing = syncing_alone().await;
    let pool = PgPool::connect(&database_url())
        .await
        .expect("the migrated database");
    let feed = format!("test-{}", Uuid::now_v7().simple());
    let package = format!("pkg-{}", Uuid::now_v7().simple());
    let artefact = recorded_holding(&pool, &package).await;
    let bundle = bundle_holding(
        &feed,
        &format!(
            r#"{{ "id": "GHSA-1", "modified": "2026-11-30T10:00:00Z",
                  "affected": [{{ "package": {{ "ecosystem": "npm", "name": "{package}" }},
                                  "ranges": [{{ "type": "SEMVER",
                                                "events": [{{ "introduced": "0" }}, {{ "fixed": "1.0.1" }}] }}] }}] }}"#
        ),
    );

    Command::new(env!("CARGO_BIN_EXE_vauban"))
        .arg("maintain")
        .env("DATABASE_URL", database_url())
        .env("VAUBAN_ADVISORY_FEEDS", &feed)
        .env("VAUBAN_ADVISORY_MIRROR", bundle.path())
        .stdout(shown_on_failure())
        .stderr(shown_on_failure())
        .status()
        .expect("vauban maintain runs");

    let found: Vec<String> =
        sqlx::query_scalar("SELECT advisory_id FROM finding WHERE artefact_digest = $1")
            .bind(&artefact)
            .fetch_all(&pool)
            .await
            .expect("findings are readable");
    assert_eq!(found, vec!["GHSA-1"]);
}

/// A repository declared `immutable`, holding `artefact` as released.
async fn released_in_a_repository_of_its_own(pool: &PgPool, artefact: &str) -> String {
    let repository = format!("releases/{}", Uuid::now_v7().simple());
    let (repository_id, artefact_id) = (Uuid::now_v7(), Uuid::now_v7());
    sqlx::query(
        "INSERT INTO repository (id, name, kind, ecosystem, is_immutable)
         VALUES ($1, $2, 'local', 'oci', true)",
    )
    .bind(repository_id)
    .bind(&repository)
    .execute(pool)
    .await
    .expect("the repository is kept");
    sqlx::query("INSERT INTO artefact (id, digest) VALUES ($1, $2)")
        .bind(artefact_id)
        .bind(artefact)
        .execute(pool)
        .await
        .expect("the artefact is kept");
    sqlx::query(
        "INSERT INTO manifest (repository_id, artefact_id, media_type)
         VALUES ($1, $2, 'application/vnd.oci.image.manifest.v1+json')",
    )
    .bind(repository_id)
    .bind(artefact_id)
    .execute(pool)
    .await
    .expect("the manifest is kept");
    repository
}

#[tokio::test]
async fn maintain_judges_at_once_a_released_artefact_whose_findings_the_sync_changed() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let feed = format!("test-{}", Uuid::now_v7().simple());
    let package = format!("pkg-{}", Uuid::now_v7().simple());
    let artefact = recorded_holding(&pool, &package).await;
    let repository = released_in_a_repository_of_its_own(&pool, &artefact).await;
    sqlx::query("DELETE FROM outbox")
        .execute(&pool)
        .await
        .expect("it was matched before this sync");
    let bundle = bundle_holding(
        &feed,
        &format!(
            r#"{{ "id": "GHSA-1", "modified": "2026-11-30T10:00:00Z",
                  "affected": [{{ "package": {{ "ecosystem": "npm", "name": "{package}" }},
                                  "ranges": [{{ "type": "SEMVER",
                                                "events": [{{ "introduced": "0" }}, {{ "fixed": "1.0.1" }}] }}] }}] }}"#
        ),
    );

    let maintained = database
        .vauban("maintain")
        .env("VAUBAN_ADVISORY_FEEDS", &feed)
        .env("VAUBAN_ADVISORY_MIRROR", bundle.path())
        .output()
        .expect("vauban maintain runs");
    assert!(maintained.status.success(), "{maintained:?}");

    let judged: Vec<String> = sqlx::query_scalar(
        "SELECT state FROM verdict WHERE repository = $1 AND artefact_digest = $2",
    )
    .bind(&repository)
    .bind(&artefact)
    .fetch_all(&pool)
    .await
    .expect("verdicts are readable");
    assert!(
        !judged.is_empty(),
        "judged by the sync that changed its findings"
    );
}

#[tokio::test]
async fn maintain_collects_garbage_and_fails_when_a_feed_cannot_be_imported() {
    let _syncing = syncing_alone().await;
    let pool = PgPool::connect(&database_url())
        .await
        .expect("the migrated database");
    let unreferenced = format!("sha256:{:0>64}", Uuid::now_v7().simple().to_string());
    sqlx::query(
        "INSERT INTO blob (digest, size, reference_count, unreferenced_since)
         VALUES ($1, 1, 0, now() - interval '2 days')",
    )
    .bind(&unreferenced)
    .execute(&pool)
    .await
    .expect("an unreferenced blob is kept");
    let empty = tempfile::tempdir().expect("a temporary directory");

    let status = Command::new(env!("CARGO_BIN_EXE_vauban"))
        .arg("maintain")
        .env("DATABASE_URL", database_url())
        .env("VAUBAN_ADVISORY_FEEDS", "a-feed-the-mirror-lacks")
        .env("VAUBAN_ADVISORY_MIRROR", empty.path())
        .stdout(shown_on_failure())
        .stderr(shown_on_failure())
        .status()
        .expect("vauban maintain runs");

    let kept: Option<String> = sqlx::query_scalar("SELECT digest FROM blob WHERE digest = $1")
        .bind(&unreferenced)
        .fetch_optional(&pool)
        .await
        .expect("blobs are readable");
    assert_eq!((status.success(), kept), (false, None));
}

#[tokio::test]
async fn maintain_syncs_no_feed_when_the_list_of_feeds_is_empty() {
    let database = OwnDatabase::migrated().await;

    let output = database
        .vauban("maintain")
        .env("VAUBAN_ADVISORY_FEEDS", "")
        .output()
        .expect("vauban maintain runs");

    assert!(output.status.success(), "{output:?}");
}

#[tokio::test]
async fn a_stray_comma_or_space_in_the_list_of_feeds_names_no_feed() {
    let database = OwnDatabase::migrated().await;
    let feed = format!("test-{}", Uuid::now_v7().simple());
    let advisory = format!("OSV-{}", Uuid::now_v7().simple());
    let bundle = bundle_for(&feed, &advisory);

    let output = database
        .vauban("maintain")
        .env("VAUBAN_ADVISORY_FEEDS", format!(" {feed} ,, "))
        .env("VAUBAN_ADVISORY_MIRROR", bundle.path())
        .output()
        .expect("vauban maintain runs");

    let pool = database.pool().await;
    let kept: Option<String> = sqlx::query_scalar("SELECT id FROM advisory WHERE feed = $1")
        .bind(&feed)
        .fetch_optional(&pool)
        .await
        .expect("advisories are readable");
    assert_eq!(
        (output.status.success(), kept),
        (true, Some(advisory)),
        "{output:?}"
    );
}
