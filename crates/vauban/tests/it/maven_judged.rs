//! A jar deployed to a Maven repository that enforces policy, judged through `serve` and `work` as
//! they run: composed from its own bytes, then served or refused by the install's policy.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use tokio::sync::MutexGuard;
use uuid::Uuid;
use vauban_composition::contract::ArtefactCompositions;
use vauban_composition::infrastructure::PostgresCompositionRecords;
use vauban_identity::application::{Holder, declare_repository_grants};
use vauban_identity::infrastructure::postgres::{PostgresGrants, PostgresPrincipals};
use vauban_identity::infrastructure::registry_token::SigningKeys;
use vauban_identity_contract::{Action, PrincipalId, Resource};
use vauban_policy::application::port::Policies;
use vauban_policy::domain::Policy;
use vauban_policy::infrastructure::postgres::PostgresPolicies;

use crate::the_policy;

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const SIGNING_KEYS: &str = "maven=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const RECORDED_WITHIN: Duration = Duration::from_secs(60);

/// Puts in force the policy a fresh install holds, for as long as the turn lasts.
async fn fresh_install_policy(pool: &PgPool) -> MutexGuard<'static, ()> {
    let turn = the_policy::turn().await;
    let policies = PostgresPolicies::new(pool.clone());
    let (version, _) = policies.current().await.expect("a policy is in force");
    policies
        .supersede(version, &Policy::default())
        .await
        .expect("the policy is in force");
    turn
}

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned())
}

async fn pool() -> PgPool {
    PgPool::connect(&database_url())
        .await
        .expect("the migrated database `just up` starts")
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// `serve`, and the address it listens on.
fn serving() -> (Running, String) {
    let mut process = Command::new(env!("CARGO_BIN_EXE_vauban"))
        .args(["serve", "--listen", "127.0.0.1:0"])
        .env("DATABASE_URL", database_url())
        .env("VAUBAN_OCI_ENABLED", "true")
        .env("VAUBAN_TOKEN_SIGNING_KEYS", SIGNING_KEYS)
        .env_remove("VAUBAN_REPOSITORIES")
        .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
        .stdout(Stdio::piped())
        .spawn()
        .expect("the vauban binary cargo built for this test runs");
    let mut stdout = BufReader::new(process.stdout.take().expect("stdout is piped"));
    let mut line = String::new();
    while !line.contains("listening on") {
        line.clear();
        assert!(
            stdout.read_line(&mut line).expect("stdout reads") > 0,
            "serve exited"
        );
    }
    let address = line
        .trim()
        .rsplit(' ')
        .next()
        .expect("an address")
        .to_owned();
    (Running(process), address)
}

/// `work`, delivering the outbox until it is dropped.
fn working() -> Running {
    Running(
        Command::new(env!("CARGO_BIN_EXE_vauban"))
            .arg("work")
            .env("VAUBAN_LISTEN", "127.0.0.1:0")
            .env("DATABASE_URL", database_url())
            .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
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
        &PostgresPrincipals::new(pool.clone()),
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

/// Every event naming `digest` made due `when` ('-infinity' first, 'infinity' never), for each
/// subscriber still owed it.
async fn due(pool: &PgPool, digest: &str, when: &str) {
    sqlx::query("UPDATE outbox SET available_at = $2::timestamptz WHERE payload->>'digest' = $1")
        .bind(digest)
        .bind(when)
        .execute(pool)
        .await
        .expect("the events are kept");
    sqlx::query(
        "UPDATE outbox_delivery d SET available_at = $2::timestamptz
         FROM outbox o
         WHERE d.event_id = o.id AND o.payload->>'digest' = $1 AND d.delivered_at IS NULL",
    )
    .bind(digest)
    .bind(when)
    .execute(pool)
    .await
    .expect("the deliveries are kept");
}

/// Whether composition recorded the artefact `digest` names before `RECORDED_WITHIN`; what that
/// asks of matching is then due first.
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
    due(pool, digest, "-infinity").await;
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
async fn deployed(pool: &PgPool, bytes: &[u8]) -> (Running, String, String, String) {
    let (deployer, bearer) = token_holder(pool).await;
    let repository = enforcing_repository(pool, &deployer).await;
    let (serve, address) = serving();
    let jar = format!("/maven/{repository}/com/acme/app/1.0/app-1.0.jar");
    let deploy = exchange(&address, "PUT", &jar, &bearer, bytes);
    assert!(deploy.starts_with("HTTP/1.1 201"), "{deploy}");
    due(pool, &digest_of(bytes), "-infinity").await;
    (serve, address, jar, bearer)
}

#[tokio::test]
async fn a_deployed_jar_composition_cannot_read_is_refused_naming_the_rule_that_fires() {
    let pool = pool().await;
    let _turn = fresh_install_policy(&pool).await;
    let bytes = format!("not a jar {}", Uuid::now_v7()).into_bytes();
    let (_serve, address, jar, bearer) = deployed(&pool, &bytes).await;
    let _work = working();
    recorded(&pool, &digest_of(&bytes)).await;

    let download = judged(&address, &jar, &bearer).await;

    assert!(download.starts_with("HTTP/1.1 403"), "{download}");
    assert!(download.contains("rule `known-composition`"), "{download}");
}

#[tokio::test]
async fn the_pom_and_a_classified_jar_of_a_refused_release_are_refused_with_it() {
    let pool = pool().await;
    let _turn = fresh_install_policy(&pool).await;
    let bytes = format!("not a jar {}", Uuid::now_v7()).into_bytes();
    let (_serve, address, jar, bearer) = deployed(&pool, &bytes).await;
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
    let _work = working();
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
    let pool = pool().await;
    let _turn = fresh_install_policy(&pool).await;
    let bytes = identified_jar();
    let (_serve, address, jar, bearer) = deployed(&pool, &bytes).await;
    let _work = working();
    recorded(&pool, &digest_of(&bytes)).await;

    let download = judged(&address, &jar, &bearer).await;

    assert!(download.starts_with("HTTP/1.1 200"), "{download}");
}

#[tokio::test]
async fn a_deployed_jar_not_composed_yet_is_answered_unavailable_with_a_retry() {
    let pool = pool().await;
    let _turn = fresh_install_policy(&pool).await;
    let bytes = identified_jar();
    let (_serve, address, jar, bearer) = deployed(&pool, &bytes).await;
    due(&pool, &digest_of(&bytes), "infinity").await;

    let download = exchange(&address, "GET", &jar, &bearer, b"");

    assert!(download.starts_with("HTTP/1.1 503"), "{download}");
    assert!(
        download.to_ascii_lowercase().contains("retry-after:"),
        "{download}"
    );
}
