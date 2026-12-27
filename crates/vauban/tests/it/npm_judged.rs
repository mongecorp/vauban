//! An npm version in a repository that enforces policy, judged through `serve` and `work` by the
//! name it is published under as well as by what its tarball holds.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

use base64::Engine;
use flate2::Compression;
use flate2::write::GzEncoder;
use sha2::{Digest as _, Sha256, Sha512};
use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;
use vauban_identity::application::{Holder, declare_repository_grants};
use vauban_identity::infrastructure::postgres::PostgresGrants;
use vauban_identity::infrastructure::registry_token::SigningKeys;
use vauban_identity_contract::{Action, PrincipalId, Resource};
use vauban_policy::application::port::Policies;
use vauban_policy::domain::{AuthoredRule, Policy, Rule, Severity};
use vauban_policy::infrastructure::postgres::PostgresPolicies;
use vauban_provenance::application::port::TrustPolicies;
use vauban_provenance::domain::{Signer, TrustDeclaration, described};
use vauban_provenance::infrastructure::PostgresTrustPolicies;

use crate::own_database::OwnDatabase;
use crate::shown_on_failure::shown_on_failure;

const SIGNING_KEYS: &str = "npm=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const JUDGED_WITHIN: Duration = Duration::from_secs(60);

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// `serve` on the spec's own database, and the address it listens on.
fn serving(database: &OwnDatabase) -> (Running, String) {
    let mut process = database
        .vauban("serve")
        .args(["--listen", "127.0.0.1:0"])
        .env("VAUBAN_OCI_ENABLED", "true")
        .env("VAUBAN_TOKEN_SIGNING_KEYS", SIGNING_KEYS)
        .env_remove("VAUBAN_REPOSITORIES")
        .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
        .stdout(Stdio::piped())
        .stderr(shown_on_failure())
        .spawn()
        .expect("the vauban binary cargo built for this test runs");
    let address = crate::announced::listening(&mut process);
    (Running(process), address)
}

/// `work` on the spec's own database, delivering its outbox until it is dropped.
fn working(database: &OwnDatabase) -> Running {
    Running(
        database
            .vauban("work")
            .env("VAUBAN_LISTEN", "127.0.0.1:0")
            .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
            .stdout(shown_on_failure())
            .stderr(shown_on_failure())
            .spawn()
            .expect("the vauban binary cargo built for this test runs"),
    )
}

/// The status line, headers and body of `method` on `path`, sent with `bearer`.
fn exchange(address: &str, method: &str, path: &str, bearer: &str, body: &[u8]) -> String {
    let mut stream = TcpStream::connect(address).expect("serve accepts");
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {bearer}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .expect("the request is sent");
    stream.write_all(body).expect("the body is sent");
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).expect("serve answers");
    String::from_utf8_lossy(&answer).into_owned()
}

/// The answer to a GET of `path` once policy has judged it, asked again while it answers 503.
async fn judged(address: &str, path: &str, bearer: &str) -> String {
    let started = Instant::now();
    loop {
        let download = exchange(address, "GET", path, bearer, b"");
        if !download.starts_with("HTTP/1.1 503") {
            return download;
        }
        assert!(
            started.elapsed() < JUDGED_WITHIN,
            "never judged: {download}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// A principal holding a live Vauban token, and the bearer token that presents it.
async fn token_holder(pool: &PgPool) -> (String, String) {
    let (principal, token) = (Uuid::now_v7(), Uuid::now_v7());
    let name = format!("publisher-{}", principal.simple());
    sqlx::query("INSERT INTO principal (id, name) VALUES ($1, $2)")
        .bind(principal)
        .bind(&name)
        .execute(pool)
        .await
        .expect("a principal is insertable");
    sqlx::query(
        "INSERT INTO token (id, owner_id, name, kind, secret_hash, expires_at)
         VALUES ($1, $2, 'npm', 'personal', $3, now() + interval '1 hour')",
    )
    .bind(token)
    .bind(principal)
    .bind(token.as_bytes().to_vec())
    .execute(pool)
    .await
    .expect("a token is insertable");
    let keys: SigningKeys = SIGNING_KEYS.parse().expect("signing keys");
    let bearer = keys.issue(PrincipalId::from_uuid(principal), Some(token));
    (name, bearer)
}

/// An npm repository of `kind` enforcing policy, which `holder` may read and write.
async fn enforcing(pool: &PgPool, kind: &str, upstream: Option<&str>, holder: &str) -> String {
    let (id, name) = (Uuid::now_v7(), format!("npm/{}", Uuid::now_v7().simple()));
    sqlx::query(
        "INSERT INTO repository (id, name, kind, ecosystem, is_immutable, upstream, is_enforcement_enabled)
         VALUES ($1, $2, $3, 'npm', false, $4, true)",
    )
    .bind(id)
    .bind(&name)
    .bind(kind)
    .bind(upstream)
    .execute(pool)
    .await
    .expect("a repository is insertable");
    let grants = [
        (Action::Read, Holder::Named(holder.to_owned())),
        (Action::Write, Holder::Named(holder.to_owned())),
    ];
    declare_repository_grants(
        &PostgresGrants::new(pool.clone()),
        Resource::repository(id),
        &grants,
    )
    .await
    .expect("the grants are declared");
    name
}

/// Imports an npm feed holding one advisory: every `left-pad` below 2.0.0 is affected.
fn advised_against_left_pad(database: &OwnDatabase) {
    let mirror = tempfile::tempdir().expect("a temporary directory");
    std::fs::create_dir(mirror.path().join("npm")).expect("a feed directory");
    let file = std::fs::File::create(mirror.path().join("npm/all.zip")).expect("an archive");
    let mut archive = zip::ZipWriter::new(file);
    archive
        .start_file("record.json", zip::write::SimpleFileOptions::default())
        .expect("an entry");
    archive
        .write_all(
            br#"{ "id": "GHSA-1", "modified": "2026-11-30T10:00:00Z",
                  "affected": [{ "package": { "ecosystem": "npm", "name": "left-pad" },
                                 "ranges": [{ "type": "SEMVER",
                                              "events": [{ "introduced": "0" }, { "fixed": "2.0.0" }] }] }] }"#,
        )
        .expect("a record");
    archive.finish().expect("a finished archive");
    let maintained = database
        .vauban("maintain")
        .env("VAUBAN_ADVISORY_FEEDS", "npm")
        .env("VAUBAN_ADVISORY_MIRROR", mirror.path())
        .output()
        .expect("vauban maintain runs");
    assert!(maintained.status.success(), "{maintained:?}");
}

/// Puts in force one rule, refusing what has a critical finding.
async fn critical_is_refused(pool: &PgPool) {
    let rule = Rule::SeverityThreshold {
        minimum: Severity::Critical,
    };
    only_in_force(pool, "no-critical", rule).await;
}

async fn only_in_force(pool: &PgPool, id: &str, rule: Rule) {
    let policies = PostgresPolicies::new(pool.clone());
    let (version, _) = policies.current().await.expect("a policy is in force");
    let refusing = Policy::new(vec![AuthoredRule {
        id: id.to_owned(),
        author: "alice".to_owned(),
        modified_at: OffsetDateTime::now_utc(),
        disabled_for: vec![],
        rule,
    }])
    .expect("one rule");
    policies
        .supersede(version, &refusing)
        .await
        .expect("the policy is in force");
}

/// A tarball, gzipped as npm packs it, holding `files` by their path.
fn tarball(files: &[(&str, &str)]) -> Vec<u8> {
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

/// A tarball whose manifest names `right-pad`.
fn naming_another_package() -> Vec<u8> {
    tarball(&[(
        "package/package.json",
        &format!(
            r#"{{"name":"right-pad","version":"1.0.0","description":"{}"}}"#,
            Uuid::now_v7()
        ),
    )])
}

/// A tarball whose manifest names `left-pad` at a version the advisory spares.
fn naming_another_version() -> Vec<u8> {
    tarball(&[(
        "package/package.json",
        &format!(
            r#"{{"name":"left-pad","version":"3.0.0","description":"{}"}}"#,
            Uuid::now_v7()
        ),
    )])
}

/// A tarball holding no manifest.
fn naming_no_package() -> Vec<u8> {
    tarball(&[("package/index.js", &format!("// {}", Uuid::now_v7()))])
}

fn integrity_of(bytes: &[u8]) -> String {
    let digest = Sha512::digest(bytes);
    format!(
        "sha512-{}",
        base64::engine::general_purpose::STANDARD.encode(digest)
    )
}

/// Publishes `package@1.0.0` as `bytes`, and names the path its tarball is downloaded from.
fn publish(address: &str, repository: &str, bearer: &str, package: &str, bytes: &[u8]) -> String {
    let publication = serde_json::json!({
        "name": package,
        "versions": { "1.0.0": {
            "name": package,
            "version": "1.0.0",
            "dist": { "integrity": integrity_of(bytes) }
        }},
        "_attachments": { format!("{package}-1.0.0.tgz"): {
            "data": base64::engine::general_purpose::STANDARD.encode(bytes),
            "length": bytes.len()
        }}
    });
    let published = exchange(
        address,
        "PUT",
        &format!("/npm/{repository}/{package}"),
        bearer,
        publication.to_string().as_bytes(),
    );
    assert!(published.starts_with("HTTP/1.1 201"), "{published}");
    format!("/npm/{repository}/{package}/-/{package}-1.0.0.tgz")
}

/// The judged download of `package@1.0.0`, published into an enforcing repository as `bytes`.
async fn published_as(package: &str, bytes: Vec<u8>) -> String {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    advised_against_left_pad(&database);
    critical_is_refused(&pool).await;
    let (publisher, bearer) = token_holder(&pool).await;
    let repository = enforcing(&pool, "local", None, &publisher).await;
    let (_serve, address) = serving(&database);
    let _work = working(&database);
    let tarball = publish(&address, &repository, &bearer, package, &bytes);
    judged(&address, &tarball, &bearer).await
}

/// Moves what was published and the verdicts kept 31 days into the past, with `serve` and
/// `work` stopped: a judgement under way would be kept as of the date it read before.
async fn a_month_passes(pool: &PgPool) {
    for moved in [
        "UPDATE package_version SET published_at = published_at - interval '31 days'",
        "UPDATE verdict SET valid_until = valid_until - interval '31 days'",
    ] {
        sqlx::query(moved)
            .execute(pool)
            .await
            .expect("instants are movable");
    }
}

/// An npm upstream serving `package@1.0.0` as `bytes`.
async fn upstream_serving(package: &str, bytes: Vec<u8>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a local port");
    let origin = format!("http://{}", listener.local_addr().expect("a bound address"));
    let packument = serde_json::json!({
        "name": package,
        "dist-tags": { "latest": "1.0.0" },
        "versions": { "1.0.0": {
            "name": package,
            "version": "1.0.0",
            "dist": {
                "tarball": format!("{origin}/{package}/-/{package}-1.0.0.tgz"),
                "integrity": integrity_of(&bytes)
            }
        }},
        "time": { "1.0.0": "2016-03-23T19:20:17.000Z" }
    });
    let router = axum::Router::new()
        .route(
            &format!("/{package}"),
            axum::routing::get(move || async move { axum::Json(packument) }),
        )
        .route(
            &format!("/{package}/-/{package}-1.0.0.tgz"),
            axum::routing::get(move || async move { bytes }),
        );
    tokio::spawn(async move { axum::serve(listener, router).await });
    origin
}

/// The judged download of `package@1.0.0`, fetched from an upstream serving it as `bytes`.
async fn fetched_as(package: &str, bytes: Vec<u8>) -> String {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    advised_against_left_pad(&database);
    critical_is_refused(&pool).await;
    let (reader, bearer) = token_holder(&pool).await;
    let upstream = upstream_serving(package, bytes).await;
    let repository = enforcing(&pool, "remote", Some(&upstream), &reader).await;
    let (_serve, address) = serving(&database);
    let _work = working(&database);

    judged(
        &address,
        &format!("/npm/{repository}/{package}/-/{package}-1.0.0.tgz"),
        &bearer,
    )
    .await
}

#[tokio::test]
async fn a_version_published_under_a_clean_name_is_served_when_its_tarball_names_a_clean_package() {
    let download = published_as("right-pad", naming_another_package()).await;

    assert!(download.starts_with("HTTP/1.1 200"), "{download}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_version_fetched_under_a_clean_name_is_served_when_its_tarball_names_a_clean_package() {
    let download = fetched_as("right-pad", naming_another_package()).await;

    assert!(download.starts_with("HTTP/1.1 200"), "{download}");
}

#[tokio::test]
async fn a_version_published_under_an_advised_name_is_refused_when_its_tarball_names_another() {
    let download = published_as("left-pad", naming_another_package()).await;

    assert!(download.starts_with("HTTP/1.1 403"), "{download}");
}

#[tokio::test]
async fn a_version_published_under_an_advised_name_is_refused_when_its_tarball_names_none() {
    let download = published_as("left-pad", naming_no_package()).await;

    assert!(download.starts_with("HTTP/1.1 403"), "{download}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_version_fetched_under_an_advised_name_is_refused_when_its_tarball_names_another() {
    let download = fetched_as("left-pad", naming_another_package()).await;

    assert!(download.starts_with("HTTP/1.1 403"), "{download}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_version_fetched_under_an_advised_name_is_refused_when_its_tarball_names_none() {
    let download = fetched_as("left-pad", naming_no_package()).await;

    assert!(download.starts_with("HTTP/1.1 403"), "{download}");
}

#[tokio::test]
async fn a_version_published_under_an_advised_version_is_refused_when_its_tarball_names_another() {
    let download = published_as("left-pad", naming_another_version()).await;

    assert!(download.starts_with("HTTP/1.1 403"), "{download}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_version_fetched_under_an_advised_version_is_refused_when_its_tarball_names_another() {
    let download = fetched_as("left-pad", naming_another_version()).await;

    assert!(download.starts_with("HTTP/1.1 403"), "{download}");
}

/// A tarball packed under `node/` naming `left-pad@1.0.0`, which npm 10.9 installs as it does one
/// packed under `package/`.
const NODE_ROOTED_LEFT_PAD: &[u8] = include_bytes!("../npm/node-root-left-pad.tgz");
/// Its clean twin, naming `right-pad@1.0.0`.
const NODE_ROOTED_RIGHT_PAD: &[u8] = include_bytes!("../npm/node-root-right-pad.tgz");

#[tokio::test]
async fn a_version_packed_under_another_root_folder_is_refused_when_its_tarball_names_an_advised_package()
 {
    let download = published_as("right-pad", NODE_ROOTED_LEFT_PAD.to_vec()).await;

    assert!(download.starts_with("HTTP/1.1 403"), "{download}");
}

#[tokio::test]
async fn a_version_packed_under_another_root_folder_is_served_when_its_tarball_names_a_clean_package()
 {
    let download = published_as("right-pad", NODE_ROOTED_RIGHT_PAD.to_vec()).await;

    assert!(download.starts_with("HTTP/1.1 200"), "{download}");
}

/// The answer to a GET of `path` once it is refused, asked again until then.
async fn refused(address: &str, path: &str, bearer: &str) -> String {
    let started = Instant::now();
    loop {
        let download = exchange(address, "GET", path, bearer, b"");
        if download.starts_with("HTTP/1.1 403") || started.elapsed() >= JUDGED_WITHIN {
            return download;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

#[tokio::test]
async fn a_version_held_before_its_name_was_matched_is_refused_once_maintain_has_run() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    advised_against_left_pad(&database);
    critical_is_refused(&pool).await;
    let (publisher, bearer) = token_holder(&pool).await;
    let repository = enforcing(&pool, "local", None, &publisher).await;
    let (_serve, address) = serving(&database);
    let bytes = naming_another_package();
    let publication = serde_json::json!({
        "name": "left-pad",
        "versions": { "1.0.0": {
            "name": "left-pad",
            "version": "1.0.0",
            "dist": { "integrity": integrity_of(&bytes) }
        }},
        "_attachments": { "left-pad-1.0.0.tgz": {
            "data": base64::engine::general_purpose::STANDARD.encode(&bytes),
            "length": bytes.len()
        }}
    });
    let published = exchange(
        &address,
        "PUT",
        &format!("/npm/{repository}/left-pad"),
        &bearer,
        publication.to_string().as_bytes(),
    );
    assert!(published.starts_with("HTTP/1.1 201"), "{published}");
    sqlx::query(
        "UPDATE outbox SET payload = payload - 'held_as' WHERE topic = 'artefact.ingested'",
    )
    .execute(&pool)
    .await
    .expect("the ingestion is as a release before this one wrote it");
    let _work = working(&database);
    let tarball = format!("/npm/{repository}/left-pad/-/left-pad-1.0.0.tgz");
    let before = judged(&address, &tarball, &bearer).await;

    maintained(&database);

    let after = refused(&address, &tarball, &bearer).await;
    assert!(before.starts_with("HTTP/1.1 200"), "{before}");
    assert!(after.starts_with("HTTP/1.1 403"), "{after}");
}

/// The `artefact.held_as` events naming `digest`.
async fn held_as_published(pool: &PgPool, digest: &str) -> Vec<serde_json::Value> {
    sqlx::query_scalar(
        "SELECT payload FROM outbox WHERE topic = 'artefact.held_as' AND payload->>'digest' = $1",
    )
    .bind(digest)
    .fetch_all(pool)
    .await
    .expect("the outbox is readable")
}

fn maintained(database: &OwnDatabase) {
    let maintained = database
        .vauban("maintain")
        .output()
        .expect("vauban maintain runs");
    assert!(maintained.status.success(), "{maintained:?}");
}

#[tokio::test]
async fn maintain_publishes_once_what_a_held_version_is_held_as() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (publisher, bearer) = token_holder(&pool).await;
    let repository = enforcing(&pool, "local", None, &publisher).await;
    let (_serve, address) = serving(&database);
    let bytes = naming_another_package();
    let publication = serde_json::json!({
        "name": "@acme/left-pad",
        "versions": { "1.0.0": {
            "name": "@acme/left-pad",
            "version": "1.0.0",
            "dist": { "integrity": integrity_of(&bytes) }
        }},
        "_attachments": { "left-pad-1.0.0.tgz": {
            "data": base64::engine::general_purpose::STANDARD.encode(&bytes),
            "length": bytes.len()
        }}
    });
    let published = exchange(
        &address,
        "PUT",
        &format!("/npm/{repository}/@acme%2fleft-pad"),
        &bearer,
        publication.to_string().as_bytes(),
    );
    assert!(published.starts_with("HTTP/1.1 201"), "{published}");
    let digest = {
        let hex: String = sha2::Sha256::digest(&bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        format!("sha256:{hex}")
    };

    maintained(&database);
    maintained(&database);

    assert_eq!(
        held_as_published(&pool, &digest)
            .await
            .iter()
            .map(|event| (event["repository"].clone(), event["held_as"].clone()))
            .collect::<Vec<_>>(),
        [(
            serde_json::json!(repository),
            serde_json::json!({ "ecosystem": "npm", "namespace": "@acme", "name": "left-pad", "version": "1.0.0" })
        )]
    );
}

/// As many versions held as `count`, none published yet as what it is held as.
async fn holding_versions(pool: &PgPool, count: i32) {
    for statement in [
        "INSERT INTO repository (id, name, kind, ecosystem)
         SELECT gen_random_uuid(), 'npm/many', 'local', 'npm' WHERE $1 > 0",
        "INSERT INTO artefact (id, digest)
         SELECT gen_random_uuid(), 'sha256:' || lpad(to_hex(n), 64, '0')
         FROM generate_series(1, $1) AS n",
        "INSERT INTO package_version
             (repository_id, package, version, artefact_id, integrity, metadata, published_by)
         SELECT repository.id, 'left-pad', '1.0.' || n, artefact.id, 'sha512-', '{}', repository.id
         FROM generate_series(1, $1) AS n
         JOIN artefact ON artefact.digest = 'sha256:' || lpad(to_hex(n), 64, '0')
         JOIN repository ON repository.name = 'npm/many'",
    ] {
        sqlx::query(statement)
            .bind(count)
            .execute(pool)
            .await
            .expect("the versions are held");
    }
}

/// How many events telling what a version is held as fall due how many seconds after the first.
async fn due_after_the_first(pool: &PgPool) -> Vec<(i32, i64)> {
    sqlx::query_as(
        "SELECT extract(epoch FROM available_at - min(available_at) OVER ())::int AS after,
                count(*)
         FROM outbox WHERE topic = 'artefact.held_as'
         GROUP BY available_at ORDER BY after",
    )
    .fetch_all(pool)
    .await
    .expect("the outbox is readable")
}

#[tokio::test]
async fn maintain_leaves_room_for_pushes_between_the_versions_it_publishes() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    holding_versions(&pool, 1_001).await;

    maintained(&database);

    assert_eq!(
        due_after_the_first(&pool).await,
        [(0, 500), (5, 500), (10, 1)]
    );
}

const RELEASE: &str =
    "https://github.com/example/app/.github/workflows/release.yml@refs/heads/main";
const GITHUB: &str = "https://token.actions.githubusercontent.com";

/// Puts in force one rule, refusing what no trusted signer signed.
async fn signature_is_required(pool: &PgPool) {
    let policies = PostgresPolicies::new(pool.clone());
    let (version, _) = policies.current().await.expect("a policy is in force");
    let requiring = Policy::new(vec![AuthoredRule {
        id: "signed".to_owned(),
        author: "alice".to_owned(),
        modified_at: OffsetDateTime::now_utc(),
        disabled_for: vec![],
        rule: Rule::SignatureRequired,
    }])
    .expect("one rule");
    policies
        .supersede(version, &requiring)
        .await
        .expect("the policy is in force");
}

/// `repository` declares that it trusts `signers` alone.
async fn trusting(pool: &PgPool, repository: &str, signers: Vec<Signer>) {
    declaring(pool, repository, signers, Vec::new()).await;
}

/// `repository` declares that it trusts `keys` alone.
async fn trusting_keys(pool: &PgPool, repository: &str, keys: &[&str]) {
    let keys = keys.iter().map(|key| (*key).to_owned()).collect();
    declaring(pool, repository, Vec::new(), keys).await;
}

async fn declaring(pool: &PgPool, repository: &str, signers: Vec<Signer>, keys: Vec<String>) {
    let authority: Uuid = sqlx::query_scalar("SELECT id FROM repository WHERE name = $1")
        .bind(repository)
        .fetch_one(pool)
        .await
        .expect("the repository is declared");
    let policies = PostgresTrustPolicies::new(pool.clone());
    let declared = policies
        .current(authority)
        .await
        .expect("the trust is readable")
        .declared(TrustDeclaration {
            signers,
            workflows: Vec::new(),
            keys,
            algorithms: None,
        })
        .expect("a trustworthy declaration");
    policies
        .keep(&declared, repository)
        .await
        .expect("the trust is kept");
}

fn release() -> Signer {
    Signer {
        identity: RELEASE.to_owned(),
        issuer: GITHUB.to_owned(),
    }
}

/// The tarball `bytes` carries a signature the release workflow made, verified against the log.
async fn signed_by_release(pool: &PgPool, bytes: &[u8]) {
    sqlx::query(
        "INSERT INTO signature_fact
                (artefact_digest, signature_digest, bundle_digest, trusted_root, identity, issuer,
                 log_id, integrated_at)
         VALUES ($1, $2, $2, 'sha256:root', $3, $4, 'a log', now())",
    )
    .bind(digest_of(bytes))
    .bind(digest_of(Uuid::now_v7().as_bytes()))
    .bind(RELEASE)
    .bind(GITHUB)
    .execute(pool)
    .await
    .expect("a verified signature is kept");
}

const RELEASE_KEY: &str = include_str!(
    "../../../contexts/provenance/vauban-provenance/tests/signatures/cosign-release.pub"
);
const ANOTHER_KEY: &str = include_str!(
    "../../../contexts/provenance/vauban-provenance/tests/signatures/cosign3-keyed.pub"
);

/// The tarball `bytes` carries a signature made with a key, verified with `RELEASE_KEY` and checked
/// against `ANOTHER_KEY`, which did not make it.
async fn signed_with_the_release_key(pool: &PgPool, bytes: &[u8]) {
    let (artefact, signature) = (digest_of(bytes), digest_of(Uuid::now_v7().as_bytes()));
    sqlx::query(
        "INSERT INTO signature_fact
                (artefact_digest, signature_digest, bundle_digest, trusted_root, refusal, assurance)
         VALUES ($1, $2, $2, 'sha256:root', 'signed-with-a-key', 'inclusion-proof')",
    )
    .bind(&artefact)
    .bind(&signature)
    .execute(pool)
    .await
    .expect("a signature made with a key is kept");
    for (key, is_verified) in [(RELEASE_KEY, true), (ANOTHER_KEY, false)] {
        sqlx::query(
            "INSERT INTO key_signature_fact
                    (artefact_digest, signature_digest, key_fingerprint, is_verified)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(&artefact)
        .bind(&signature)
        .bind(described(key).expect("a usable key").fingerprint)
        .bind(is_verified)
        .execute(pool)
        .await
        .expect("the check against a key is kept");
    }
}

fn digest_of(content: &[u8]) -> String {
    let hex: String = Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
}

/// Why the latest refusal of `bytes` found no trusted signature.
async fn signature_shortfall(pool: &PgPool, bytes: &[u8]) -> Option<String> {
    sqlx::query_scalar(
        "SELECT signature FROM denial WHERE artefact_digest = $1 ORDER BY ref DESC LIMIT 1",
    )
    .bind(digest_of(bytes))
    .fetch_one(pool)
    .await
    .expect("a refusal is kept")
}

#[tokio::test]
async fn a_version_signed_by_whom_its_repository_trusts_is_served_until_that_trust_is_withdrawn() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    signature_is_required(&pool).await;
    let (publisher, bearer) = token_holder(&pool).await;
    let repository = enforcing(&pool, "local", None, &publisher).await;
    trusting(&pool, &repository, vec![release()]).await;
    let bytes = naming_another_package();
    signed_by_release(&pool, &bytes).await;
    let (_serve, address) = serving(&database);
    let _work = working(&database);
    let tarball = publish(&address, &repository, &bearer, "right-pad", &bytes);
    let before = judged(&address, &tarball, &bearer).await;

    trusting(&pool, &repository, Vec::new()).await;

    let after = refused(&address, &tarball, &bearer).await;
    assert!(before.starts_with("HTTP/1.1 200"), "{before}");
    assert!(after.starts_with("HTTP/1.1 403"), "{after}");
    assert_eq!(
        signature_shortfall(&pool, &bytes).await.as_deref(),
        Some("signed-by-untrusted")
    );
    assert!(
        after.contains(&format!(
            "It is signed only by {RELEASE}, identity issued by {GITHUB}, a signer {repository} does \
             not trust."
        )),
        "{after}"
    );
}

#[tokio::test]
async fn a_version_signed_with_a_key_its_repository_trusts_is_served_until_another_key_replaces_it()
{
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    signature_is_required(&pool).await;
    let (publisher, bearer) = token_holder(&pool).await;
    let repository = enforcing(&pool, "local", None, &publisher).await;
    trusting_keys(&pool, &repository, &[RELEASE_KEY]).await;
    let bytes = naming_another_package();
    signed_with_the_release_key(&pool, &bytes).await;
    let (_serve, address) = serving(&database);
    let _work = working(&database);
    let tarball = publish(&address, &repository, &bearer, "right-pad", &bytes);
    let before = judged(&address, &tarball, &bearer).await;

    trusting_keys(&pool, &repository, &[ANOTHER_KEY]).await;

    let after = refused(&address, &tarball, &bearer).await;
    assert!(before.starts_with("HTTP/1.1 200"), "{before}");
    assert!(after.starts_with("HTTP/1.1 403"), "{after}");
    assert_eq!(
        signature_shortfall(&pool, &bytes).await.as_deref(),
        Some("signed-with-untrusted-key")
    );
    assert!(
        after.contains(&format!(
            "It is signed only with a key {repository} does not trust."
        )),
        "{after}"
    );
}

#[tokio::test]
async fn an_unsigned_version_is_refused_as_unsigned() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    signature_is_required(&pool).await;
    let (publisher, bearer) = token_holder(&pool).await;
    let repository = enforcing(&pool, "local", None, &publisher).await;
    trusting(&pool, &repository, vec![release()]).await;
    let bytes = naming_another_package();
    let (_serve, address) = serving(&database);
    let _work = working(&database);
    let tarball = publish(&address, &repository, &bearer, "right-pad", &bytes);

    let download = judged(&address, &tarball, &bearer).await;

    assert!(download.starts_with("HTTP/1.1 403"), "{download}");
    assert_eq!(
        signature_shortfall(&pool, &bytes).await.as_deref(),
        Some("unsigned")
    );
    assert!(
        download.contains(&format!(
            "It is unsigned. {repository} serves only what a signer it trusts has signed."
        )),
        "{download}"
    );
}

#[tokio::test]
async fn a_version_served_once_is_refused_when_it_outlives_the_age_policy_allows() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let within_30_days = Rule::ArtefactStaleness {
        maximum_age_days: 30,
    };
    only_in_force(&pool, "recent", within_30_days).await;
    let (publisher, bearer) = token_holder(&pool).await;
    let repository = enforcing(&pool, "local", None, &publisher).await;
    let (serve, address) = serving(&database);
    let work = working(&database);
    let bytes = naming_another_version();
    let tarball = publish(&address, &repository, &bearer, "left-pad", &bytes);
    let young = judged(&address, &tarball, &bearer).await;
    assert!(young.starts_with("HTTP/1.1 200"), "{young}");

    drop((serve, work));
    a_month_passes(&pool).await;
    let (_serve, address) = serving(&database);

    let old = judged(&address, &tarball, &bearer).await;
    assert!(old.starts_with("HTTP/1.1 403"), "{old}");
    assert!(old.contains("recent"), "{old}");
}
