//! The findings register counts an npm version or a Maven release in each repository that receives
//! it, through `serve` and `work` as they run, though its findings were already known.

use std::io::Write;
use std::time::{Duration, Instant};

use base64::Engine;
use flate2::Compression;
use flate2::write::GzEncoder;
use sha2::{Digest as _, Sha512};
use sqlx::PgPool;
use uuid::Uuid;
use vauban_intel::application::port::{FindingsRegister, RegisterFilter, RegisterScope};
use vauban_intel::infrastructure::postgres::PostgresFindings;

use crate::own_database::OwnDatabase;
use crate::served_registry::ServedRegistry;

const COUNTED_WITHIN: Duration = Duration::from_secs(60);
const FIRST: &str = "first";
const SECOND: &str = "second";
const JSON: &str = "application/json";
const LEFT_PAD: &str = r#"{ "id": "GHSA-1", "modified": "2026-11-30T10:00:00Z",
    "affected": [{ "package": { "ecosystem": "npm", "name": "left-pad" },
                   "ranges": [{ "type": "SEMVER",
                                "events": [{ "introduced": "0" }, { "fixed": "2.0.0" }] }] }] }"#;
const ACME_APP: &str = r#"{ "id": "GHSA-2", "modified": "2026-11-30T10:00:00Z",
    "affected": [{ "package": { "ecosystem": "Maven", "name": "com.acme:app" },
                   "ranges": [{ "type": "ECOSYSTEM",
                                "events": [{ "introduced": "0" }, { "fixed": "2.0" }] }] }] }"#;

/// Two repositories of `ecosystem`, on an install that knows one advisory of `feed`.
async fn two_repositories(ecosystem: &str, feed: &str, advisory: &str) -> (ServedRegistry, PgPool) {
    let registry = ServedRegistry::holding(&[FIRST, SECOND]).await;
    let pool = registry.database.pool().await;
    sqlx::query("UPDATE repository SET ecosystem = $1")
        .bind(ecosystem)
        .execute(&pool)
        .await
        .expect("the repositories are of the ecosystem");
    imported(&registry.database, feed, advisory);
    (registry, pool)
}

fn imported(database: &OwnDatabase, feed: &str, advisory: &str) {
    let mirror = tempfile::tempdir().expect("a temporary directory");
    std::fs::create_dir(mirror.path().join(feed)).expect("a feed directory");
    let file = std::fs::File::create(mirror.path().join(feed).join("all.zip"));
    let mut archive = zip::ZipWriter::new(file.expect("an archive"));
    archive
        .start_file("record.json", zip::write::SimpleFileOptions::default())
        .and_then(|()| Ok(archive.write_all(advisory.as_bytes())?))
        .expect("a record");
    archive.finish().expect("a finished archive");
    let maintained = database
        .vauban("maintain")
        .env("VAUBAN_ADVISORY_FEEDS", feed)
        .env("VAUBAN_ADVISORY_MIRROR", mirror.path())
        .output()
        .expect("vauban maintain runs");
    assert!(maintained.status.success(), "{maintained:?}");
}

/// How many holdings the register says its one advisory affects.
async fn counted(pool: &PgPool) -> u64 {
    let register = PostgresFindings::new(pool.clone());
    let page = register
        .page(
            &RegisterScope::Install,
            &RegisterFilter::default(),
            None,
            50,
        )
        .await
        .expect("the register is readable");
    page.iter().map(|advisory| advisory.affected).sum()
}

/// Completes once the register counts `expected`, or fails saying what it counts instead.
async fn counts(pool: &PgPool, expected: u64) {
    let started = Instant::now();
    while counted(pool).await != expected {
        assert!(
            started.elapsed() < COUNTED_WITHIN,
            "{} counted, not {expected}",
            counted(pool).await
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// What the register counts once every holding was counted again from the start.
async fn counted_after_a_rebuild(pool: &PgPool) -> u64 {
    sqlx::query(
        r#"INSERT INTO outbox (id, topic, payload)
           VALUES ($1, 'exposure.rebuild_requested', '{"after": null}')"#,
    )
    .bind(Uuid::now_v7())
    .execute(pool)
    .await
    .expect("a rebuild is requestable");
    let started = Instant::now();
    loop {
        let is_under_way: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM outbox WHERE topic = 'exposure.rebuild_requested')",
        )
        .fetch_one(pool)
        .await
        .expect("the outbox is readable");
        if !is_under_way {
            return counted(pool).await;
        }
        assert!(started.elapsed() < COUNTED_WITHIN, "never rebuilt");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// A tarball of this spec's own naming `left-pad@1.0.0`.
fn left_pad() -> Vec<u8> {
    let manifest = format!(
        r#"{{"name":"left-pad","version":"1.0.0","description":"{}"}}"#,
        Uuid::now_v7()
    );
    let mut header = tar::Header::new_gnu();
    header.set_size(manifest.len() as u64);
    header.set_mode(0o644);
    let mut builder = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    builder
        .append_data(&mut header, "package/package.json", manifest.as_bytes())
        .expect("appending to memory");
    let tarball = builder.into_inner().expect("a finished archive");
    tarball.finish().expect("a finished gzip stream")
}

fn integrity_of(bytes: &[u8]) -> String {
    let digest = Sha512::digest(bytes);
    let encoded = base64::engine::general_purpose::STANDARD.encode(digest);
    format!("sha512-{encoded}")
}

fn publish(registry: &ServedRegistry, repository: &str, tarball: &[u8]) {
    let publication = serde_json::json!({
        "name": "left-pad",
        "versions": { "1.0.0": {
            "name": "left-pad",
            "version": "1.0.0",
            "dist": { "integrity": integrity_of(tarball) }
        }},
        "_attachments": { "left-pad-1.0.0.tgz": {
            "data": base64::engine::general_purpose::STANDARD.encode(tarball),
            "length": tarball.len()
        }}
    });
    let path = format!("/npm/{repository}/left-pad");
    let answer = registry.asks("PUT", &path, JSON, publication.to_string().as_bytes());
    assert_eq!(answer.status, 201, "{}", answer.body);
}

/// An npm upstream serving `left-pad@1.0.0` as `tarball`.
async fn upstream_serving(tarball: Vec<u8>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a local port");
    let origin = format!("http://{}", listener.local_addr().expect("a bound address"));
    let packument = serde_json::json!({
        "name": "left-pad",
        "dist-tags": { "latest": "1.0.0" },
        "versions": { "1.0.0": {
            "name": "left-pad",
            "version": "1.0.0",
            "dist": {
                "tarball": format!("{origin}/left-pad/-/left-pad-1.0.0.tgz"),
                "integrity": integrity_of(&tarball)
            }
        }},
        "time": { "1.0.0": "2016-03-23T19:20:17.000Z" }
    });
    let router = axum::Router::new()
        .route(
            "/left-pad",
            axum::routing::get(move || async move { axum::Json(packument) }),
        )
        .route(
            "/left-pad/-/left-pad-1.0.0.tgz",
            axum::routing::get(move || async move { tarball }),
        );
    tokio::spawn(async move { axum::serve(listener, router).await });
    origin
}

/// A jar of this spec's own naming `com.acme:app:1.0`.
fn acme_app() -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    writer
        .start_file("META-INF/maven/com.acme/app/pom.properties", options)
        .expect("an entry");
    write!(
        writer,
        "groupId=com.acme\nartifactId=app\nversion=1.0\n# {}\n",
        Uuid::now_v7()
    )
    .expect("the properties");
    writer.finish().expect("a finished jar").into_inner()
}

fn jar_in(repository: &str) -> String {
    format!("/maven/{repository}/com/acme/app/1.0/app-1.0.jar")
}

fn deploy(registry: &ServedRegistry, repository: &str, jar: &[u8]) {
    let path = jar_in(repository);
    let answer = registry.asks("PUT", &path, "application/java-archive", jar);
    assert_eq!(answer.status, 201, "{}", answer.body);
}

#[tokio::test]
async fn an_npm_version_published_into_a_second_repository_is_counted_there_too() {
    let (registry, pool) = two_repositories("npm", "npm", LEFT_PAD).await;
    let tarball = left_pad();
    publish(&registry, FIRST, &tarball);
    counts(&pool, 1).await;

    publish(&registry, SECOND, &tarball);

    counts(&pool, 2).await;
    assert_eq!(counted_after_a_rebuild(&pool).await, 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_npm_version_fetched_through_a_remote_repository_is_counted_there_too() {
    let (registry, pool) = two_repositories("npm", "npm", LEFT_PAD).await;
    let tarball = left_pad();
    let upstream = upstream_serving(tarball.clone()).await;
    sqlx::query("UPDATE repository SET kind = 'remote', upstream = $1 WHERE name = $2")
        .bind(upstream)
        .bind(SECOND)
        .execute(&pool)
        .await
        .expect("the second repository is remote");
    publish(&registry, FIRST, &tarball);
    counts(&pool, 1).await;

    let path = format!("/npm/{SECOND}/left-pad/-/left-pad-1.0.0.tgz");
    let fetched = registry.asks("GET", &path, JSON, b"");

    assert_eq!(fetched.status, 200, "{}", fetched.body);
    counts(&pool, 2).await;
    assert_eq!(counted_after_a_rebuild(&pool).await, 2);
}

#[tokio::test]
async fn a_maven_release_deployed_into_a_second_repository_is_counted_there_too() {
    let (registry, pool) = two_repositories("maven", "Maven", ACME_APP).await;
    let jar = acme_app();
    deploy(&registry, FIRST, &jar);
    counts(&pool, 1).await;

    deploy(&registry, SECOND, &jar);

    counts(&pool, 2).await;
    assert_eq!(counted_after_a_rebuild(&pool).await, 2);
}

#[tokio::test]
async fn a_maven_release_withdrawn_from_a_repository_is_counted_there_no_more() {
    let (registry, pool) = two_repositories("maven", "Maven", ACME_APP).await;
    let jar = acme_app();
    deploy(&registry, FIRST, &jar);
    deploy(&registry, SECOND, &jar);
    counts(&pool, 2).await;

    let checksum = format!("{}.sha1", jar_in(SECOND));
    let wrong = "0".repeat(40);
    let refused = registry.asks("PUT", &checksum, "text/plain", wrong.as_bytes());

    assert!(refused.status >= 400, "{}", refused.status);
    counts(&pool, 1).await;
    assert_eq!(counted_after_a_rebuild(&pool).await, 1);
}
