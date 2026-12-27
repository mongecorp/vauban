//! A jar deployed to a Maven repository that enforces policy, judged through `serve` and `work` as
//! they run: composed from its own bytes, then served or refused by the install's policy.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;
use vauban_composition::contract::{ArtefactCompositions, SuppliedSbom, SuppliedSboms};
use vauban_composition::infrastructure::PostgresCompositionRecords;
use vauban_identity::application::{Holder, declare_repository_grants};
use vauban_identity::infrastructure::postgres::PostgresGrants;
use vauban_identity::infrastructure::registry_token::SigningKeys;
use vauban_identity_contract::{Action, PrincipalId, Resource};
use vauban_policy::application::port::Policies;
use vauban_policy::domain::{AuthoredRule, Policy, Rule, Severity};
use vauban_policy::infrastructure::postgres::PostgresPolicies;

use crate::own_database::OwnDatabase;
use crate::shown_on_failure::shown_on_failure;

const SIGNING_KEYS: &str = "maven=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const RECORDED_WITHIN: Duration = Duration::from_secs(60);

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

/// The status line and body of `method` on `path`, sent with `bearer`.
fn exchange(address: &str, method: &str, path: &str, bearer: &str, body: &[u8]) -> String {
    let mut stream = TcpStream::connect(address).expect("serve accepts");
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {bearer}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .expect("the request is sent");
    stream.write_all(body).expect("the body is sent");
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).expect("serve answers");
    String::from_utf8_lossy(&answer).into_owned()
}

/// A principal holding a live Vauban token, and the bearer token that presents it.
async fn token_holder(pool: &PgPool) -> (String, String) {
    let (principal, token) = (Uuid::now_v7(), Uuid::now_v7());
    let name = format!("deployer-{}", principal.simple());
    sqlx::query("INSERT INTO principal (id, name) VALUES ($1, $2)")
        .bind(principal)
        .bind(&name)
        .execute(pool)
        .await
        .expect("a principal is insertable");
    sqlx::query(
        "INSERT INTO token (id, owner_id, name, kind, secret_hash, expires_at)
         VALUES ($1, $2, 'maven', 'personal', $3, now() + interval '1 hour')",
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

/// A Maven repository enforcing policy, into which `deployer` may deploy and from which it may
/// read.
async fn enforcing_repository(pool: &PgPool, deployer: &str) -> String {
    let (id, name) = (Uuid::now_v7(), format!("java/{}", Uuid::now_v7().simple()));
    sqlx::query(
        "INSERT INTO repository (id, name, kind, ecosystem, is_immutable, is_enforcement_enabled)
         VALUES ($1, $2, 'local', 'maven', false, true)",
    )
    .bind(id)
    .bind(&name)
    .execute(pool)
    .await
    .expect("a repository is insertable");
    let grants = [
        (Action::Read, Holder::Named(deployer.to_owned())),
        (Action::Write, Holder::Named(deployer.to_owned())),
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

/// A jar naming `com.acme:app:1.0` in its `pom.properties`.
fn identified_jar() -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    writer
        .start_file(
            "META-INF/maven/com.acme/app/pom.properties",
            zip::write::SimpleFileOptions::default(),
        )
        .expect("an entry");
    writer
        .write_all(
            format!(
                "groupId=com.acme\nartifactId=app\nversion=1.0\n# {}\n",
                Uuid::now_v7()
            )
            .as_bytes(),
        )
        .expect("the properties");
    writer.finish().expect("a finished jar").into_inner()
}

fn digest_of(bytes: &[u8]) -> String {
    let hex: String = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
}

/// Whether composition recorded the artefact `digest` names before `RECORDED_WITHIN`.
async fn recorded(pool: &PgPool, digest: &str) {
    let compositions = PostgresCompositionRecords::new(pool.clone());
    let started = Instant::now();
    while compositions
        .quality(digest)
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
}

/// The answer to a GET of `path` once policy has judged it, asked again while it answers 503, as a
/// Maven client does on `Retry-After`.
async fn judged(address: &str, path: &str, bearer: &str) -> String {
    let started = Instant::now();
    loop {
        let download = exchange(address, "GET", path, bearer, b"");
        if !download.starts_with("HTTP/1.1 503") {
            return download;
        }
        assert!(
            started.elapsed() < RECORDED_WITHIN,
            "never judged: {download}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// A release's main jar deployed as `bytes` into an enforcing repository: `serve`, the repository's
/// jar path and the deployer's bearer.
async fn deployed(database: &OwnDatabase, bytes: &[u8]) -> (Running, String, String, String) {
    let pool = database.pool().await;
    let (deployer, bearer) = token_holder(&pool).await;
    let repository = enforcing_repository(&pool, &deployer).await;
    let (serve, address) = serving(database);
    let jar = format!("/maven/{repository}/com/acme/app/1.0/app-1.0.jar");
    let deploy = exchange(&address, "PUT", &jar, &bearer, bytes);
    assert!(deploy.starts_with("HTTP/1.1 201"), "{deploy}");
    (serve, address, jar, bearer)
}

#[tokio::test]
async fn a_deployed_jar_composition_cannot_read_is_refused_naming_the_rule_that_fires() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let bytes = format!("not a jar {}", Uuid::now_v7()).into_bytes();
    let (_serve, address, jar, bearer) = deployed(&database, &bytes).await;
    let _work = working(&database);
    recorded(&pool, &digest_of(&bytes)).await;

    let download = judged(&address, &jar, &bearer).await;

    assert!(download.starts_with("HTTP/1.1 403"), "{download}");
    assert!(download.contains("rule `known-composition`"), "{download}");
}

#[tokio::test]
async fn the_pom_and_a_classified_jar_of_a_refused_release_are_refused_with_it() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let bytes = format!("not a jar {}", Uuid::now_v7()).into_bytes();
    let (_serve, address, jar, bearer) = deployed(&database, &bytes).await;
    let release = jar.trim_end_matches("app-1.0.jar").to_owned();
    for file in ["app-1.0.pom", "app-1.0-sources.jar"] {
        let deploy = exchange(
            &address,
            "PUT",
            &format!("{release}{file}"),
            &bearer,
            file.as_bytes(),
        );
        assert!(deploy.starts_with("HTTP/1.1 201"), "{deploy}");
    }
    let _work = working(&database);
    recorded(&pool, &digest_of(&bytes)).await;

    let mut downloads = Vec::new();
    for file in ["app-1.0.pom", "app-1.0-sources.jar"] {
        downloads.push(judged(&address, &format!("{release}{file}"), &bearer).await);
    }

    for download in downloads {
        assert!(download.starts_with("HTTP/1.1 403"), "{download}");
        assert!(download.contains("rule `known-composition`"), "{download}");
    }
}

#[tokio::test]
async fn a_deployed_jar_that_names_its_coordinates_is_served_once_composed() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let bytes = identified_jar();
    let (_serve, address, jar, bearer) = deployed(&database, &bytes).await;
    let _work = working(&database);
    recorded(&pool, &digest_of(&bytes)).await;

    let download = judged(&address, &jar, &bearer).await;

    assert!(download.starts_with("HTTP/1.1 200"), "{download}");
}

#[tokio::test]
async fn a_deployed_jar_not_composed_yet_is_answered_unavailable_with_a_retry() {
    let database = OwnDatabase::migrated().await;
    let bytes = identified_jar();
    let (_serve, address, jar, bearer) = deployed(&database, &bytes).await;

    let download = exchange(&address, "GET", &jar, &bearer, b"");

    assert!(download.starts_with("HTTP/1.1 503"), "{download}");
    assert!(
        download.to_ascii_lowercase().contains("retry-after:"),
        "{download}"
    );
}

#[tokio::test]
async fn a_snapshot_deployed_twice_is_listed_once_and_mapped_to_its_newest_build() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (deployer, bearer) = token_holder(&pool).await;
    let repository = enforcing_repository(&pool, &deployer).await;
    let (_serve, address) = serving(&database);
    let snapshot = format!("/maven/{repository}/com/acme/app/1.0-SNAPSHOT");
    for build in ["1.0-20261223.021500-1", "1.0-20261224.000000-2"] {
        let jar = format!("{snapshot}/app-{build}.jar");
        let deploy = exchange(&address, "PUT", &jar, &bearer, build.as_bytes());
        assert!(deploy.starts_with("HTTP/1.1 201"), "{deploy}");
    }

    let artifact = exchange(
        &address,
        "GET",
        &format!("/maven/{repository}/com/acme/app/maven-metadata.xml"),
        &bearer,
        b"",
    );
    let version = exchange(
        &address,
        "GET",
        &format!("{snapshot}/maven-metadata.xml"),
        &bearer,
        b"",
    );

    assert!(
        artifact.contains("<versions>\n      <version>1.0-SNAPSHOT</version>\n    </versions>"),
        "{artifact}"
    );
    assert!(
        version.contains("<buildNumber>2</buildNumber>")
            && version.contains("<value>1.0-20261224.000000-2</value>"),
        "{version}"
    );
}

/// Imports a Maven feed holding one advisory: every `com.acme:app` below 2.0 is affected.
fn advised_against_acme_app(database: &OwnDatabase) {
    let mirror = tempfile::tempdir().expect("a temporary directory");
    std::fs::create_dir(mirror.path().join("Maven")).expect("a feed directory");
    let file = std::fs::File::create(mirror.path().join("Maven/all.zip")).expect("an archive");
    let mut archive = zip::ZipWriter::new(file);
    archive
        .start_file("record.json", zip::write::SimpleFileOptions::default())
        .expect("an entry");
    archive
        .write_all(
            br#"{ "id": "GHSA-2", "modified": "2026-11-30T10:00:00Z",
                  "affected": [{ "package": { "ecosystem": "Maven", "name": "com.acme:app" },
                                 "ranges": [{ "type": "ECOSYSTEM",
                                              "events": [{ "introduced": "0" }, { "fixed": "2.0" }] }] }] }"#,
        )
        .expect("a record");
    archive.finish().expect("a finished archive");
    let maintained = database
        .vauban("maintain")
        .env("VAUBAN_ADVISORY_FEEDS", "Maven")
        .env("VAUBAN_ADVISORY_MIRROR", mirror.path())
        .output()
        .expect("vauban maintain runs");
    assert!(maintained.status.success(), "{maintained:?}");
}

/// Puts in force one rule, refusing what has a critical finding.
async fn critical_is_refused(pool: &PgPool) {
    let minimum = Severity::Critical;
    in_force(pool, "no-critical", Rule::SeverityThreshold { minimum }).await;
}

/// Puts `rule` alone in force.
async fn in_force(pool: &PgPool, id: &str, rule: Rule) {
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

#[tokio::test]
async fn a_release_refused_for_its_age_is_served_once_withdrawn_and_deployed_again() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let within_30_days = Rule::ArtefactStaleness {
        maximum_age_days: 30,
    };
    in_force(&pool, "recent", within_30_days).await;
    let bytes = identified_jar();
    let (_serve, address, jar, bearer) = deployed(&database, &bytes).await;
    let _work = working(&database);
    database.all_delivered().await;
    let a_month_passes =
        "UPDATE vauban.maven_file SET deployed_at = deployed_at - interval '31 days';
         UPDATE vauban.verdict SET valid_until = valid_until - interval '31 days';";
    database.as_superuser(a_month_passes).await;
    let sent = |method, path: &str, body: &[u8]| exchange(&address, method, path, &bearer, body);
    let refused = judged(&address, &jar, &bearer).await;
    assert!(refused.starts_with("HTTP/1.1 403"), "{refused}");
    assert!(refused.contains("rule `recent`"), "{refused}");

    let deployed_just_now = "UPDATE vauban.maven_file SET deployed_at = now()";
    database.as_superuser(deployed_just_now).await;
    let withdrawn = sent("PUT", &format!("{jar}.sha1"), &[b'0'; 40]);
    assert!(withdrawn.starts_with("HTTP/1.1 4"), "{withdrawn}");
    assert!(sent("GET", &jar, b"").starts_with("HTTP/1.1 404"));
    let deployed_again = sent("PUT", &jar, &bytes);
    assert!(
        deployed_again.starts_with("HTTP/1.1 201"),
        "{deployed_again}"
    );
    database.all_delivered().await;

    let download = judged(&address, &jar, &bearer).await;
    assert!(download.starts_with("HTTP/1.1 200"), "{download}");
}

/// A jar of this spec's own holding `entries` by their path.
fn jar_holding(entries: &[(&str, &str)]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let marker = format!("{}", Uuid::now_v7());
    for (path, contents) in entries.iter().chain([&("marker.txt", marker.as_str())]) {
        writer
            .start_file(*path, zip::write::SimpleFileOptions::default())
            .expect("an entry");
        writer.write_all(contents.as_bytes()).expect("the entry");
    }
    writer.finish().expect("a finished jar").into_inner()
}

/// A jar whose `pom.properties` names `com.acme:artifact:1.0`.
fn jar_naming(artifact: &str) -> Vec<u8> {
    jar_holding(&[(
        &format!("META-INF/maven/com.acme/{artifact}/pom.properties"),
        &format!("groupId=com.acme\nartifactId={artifact}\nversion=1.0\n"),
    )])
}

/// The judged download of the main jar of `com.acme:artifact:1.0`, deployed as `bytes` into an
/// enforcing repository, under a policy refusing what is advised against `com.acme:app`.
async fn deployed_as(artifact: &str, bytes: Vec<u8>) -> String {
    deployed_as_its(artifact, "jar", bytes).await
}

/// The judged download of the main `extension` archive of `com.acme:artifact:1.0`, deployed as
/// `bytes` into an enforcing repository, under a policy refusing what is advised against
/// `com.acme:app`.
async fn deployed_as_its(artifact: &str, extension: &str, bytes: Vec<u8>) -> String {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    advised_against_acme_app(&database);
    critical_is_refused(&pool).await;
    let (deployer, bearer) = token_holder(&pool).await;
    let repository = enforcing_repository(&pool, &deployer).await;
    let (_serve, address) = serving(&database);
    let _work = working(&database);
    let jar = format!("/maven/{repository}/com/acme/{artifact}/1.0/{artifact}-1.0.{extension}");
    let deploy = exchange(&address, "PUT", &jar, &bearer, &bytes);
    assert!(deploy.starts_with("HTTP/1.1 201"), "{deploy}");

    judged(&address, &jar, &bearer).await
}

#[tokio::test]
async fn a_jar_deployed_at_advised_coordinates_is_refused_when_it_names_none() {
    let download = deployed_as("app", jar_holding(&[("com/acme/App.class", "class")])).await;

    assert!(download.starts_with("HTTP/1.1 403"), "{download}");
}

#[tokio::test]
async fn a_jar_deployed_at_advised_coordinates_is_refused_when_it_names_others() {
    let download = deployed_as("app", jar_naming("other")).await;

    assert!(download.starts_with("HTTP/1.1 403"), "{download}");
}

#[tokio::test]
async fn a_jar_deployed_at_advised_coordinates_naming_them_too_is_refused() {
    let download = deployed_as("app", jar_naming("app")).await;

    assert!(download.starts_with("HTTP/1.1 403"), "{download}");
}

#[tokio::test]
async fn a_jar_deployed_at_clean_coordinates_is_refused_when_it_names_advised_ones() {
    let download = deployed_as("clean", jar_naming("app")).await;

    assert!(download.starts_with("HTTP/1.1 403"), "{download}");
}

#[tokio::test]
async fn a_jar_deployed_at_clean_coordinates_naming_them_too_is_served() {
    let download = deployed_as("clean", jar_naming("clean")).await;

    assert!(download.starts_with("HTTP/1.1 200"), "{download}");
}

#[tokio::test]
async fn a_war_deployed_at_advised_coordinates_is_refused_by_the_rule_that_finds_it() {
    let download = deployed_as_its(
        "app",
        "war",
        jar_holding(&[("WEB-INF/web.xml", "<web-app/>")]),
    )
    .await;

    assert!(download.starts_with("HTTP/1.1 403"), "{download}");
    assert!(download.contains("rule `no-critical`"), "{download}");
}

#[tokio::test]
async fn a_war_deployed_at_clean_coordinates_naming_them_too_is_served() {
    let download = deployed_as_its("clean", "war", jar_naming("clean")).await;

    assert!(download.starts_with("HTTP/1.1 200"), "{download}");
}

/// What is recorded as supplied for `digest` once something is, before `RECORDED_WITHIN`.
async fn supplied_for(pool: &PgPool, digest: &str) -> Vec<SuppliedSbom> {
    let compositions = PostgresCompositionRecords::new(pool.clone());
    let started = Instant::now();
    loop {
        let supplied = compositions
            .supplied(digest)
            .await
            .expect("the read model is readable");
        if !supplied.is_empty() {
            return supplied;
        }
        assert!(
            started.elapsed() < RECORDED_WITHIN,
            "no supplied SBOM recorded for {digest}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

async fn principal_named(pool: &PgPool, name: &str) -> String {
    let id: Uuid = sqlx::query_scalar("SELECT id FROM principal WHERE name = $1")
        .bind(name)
        .fetch_one(pool)
        .await
        .expect("the principal exists");
    id.to_string()
}

#[tokio::test]
async fn a_cyclonedx_sbom_deployed_beside_a_jar_is_recorded_as_supplied_by_its_deployer() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (deployer, bearer) = token_holder(&pool).await;
    let repository = enforcing_repository(&pool, &deployer).await;
    let (_serve, address) = serving(&database);
    let release = format!("/maven/{repository}/com/acme/app/1.0");
    let bytes = identified_jar();
    let sbom = br#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}"#;
    for (file, content) in [
        ("app-1.0.jar", &bytes[..]),
        ("app-1.0-cyclonedx.json", sbom),
    ] {
        let deploy = exchange(
            &address,
            "PUT",
            &format!("{release}/{file}"),
            &bearer,
            content,
        );
        assert!(deploy.starts_with("HTTP/1.1 201"), "{deploy}");
    }
    let _work = working(&database);

    let supplied = supplied_for(&pool, &digest_of(&bytes)).await;

    assert_eq!(
        (supplied.len(), supplied[0].supplier.clone()),
        (1, principal_named(&pool, &deployer).await)
    );
}
