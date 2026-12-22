//! A pull `serve` holds while its artefact is still being evaluated is answered once `work` has
//! evaluated it.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use uuid::Uuid;
use vauban_identity::application::{Holder, declare_repository_grants};
use vauban_identity::infrastructure::postgres::{PostgresGrants, PostgresPrincipals};
use vauban_identity::infrastructure::registry_token::SigningKeys;
use vauban_identity_contract::{Action, PrincipalId, Resource};

use crate::own_database::OwnDatabase;

const SIGNING_KEYS: &str = "held=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const PUBLISHED: &str = r#"{
  "name": "left-pad",
  "versions": { "1.0.0": { "name": "left-pad", "version": "1.0.0", "dist": {
    "integrity": "sha512-m3HSJL1i83hdltRq0+o9czGb+8KJDKra4t/3JRlnPKcjI8PZm6XBHXx6zG4UuMXaDEZjR1wuXDre9G9zvN7AQw==" } } },
  "_attachments": { "left-pad-1.0.0.tgz": { "data": "aGVsbG8=", "length": 5 } } }"#;
const JSON: &str = "application/json";
const IMAGE_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";

/// A process of Vauban's, stopped with the spec.
struct Running {
    process: Child,
    address: String,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn running(mut command: Command) -> Running {
    let mut process = command
        .args(["--listen", "127.0.0.1:0"])
        .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
        .stdout(Stdio::piped())
        .spawn()
        .expect("the vauban binary cargo built for this test runs");
    let mut stdout = BufReader::new(process.stdout.take().expect("stdout is piped"));
    let mut line = String::new();
    while !line.contains("listening on") {
        line.clear();
        let read = stdout.read_line(&mut line).expect("stdout reads");
        assert!(read > 0, "the process exited");
    }
    std::thread::spawn(move || std::io::copy(&mut stdout, &mut std::io::sink()));
    let address = line.trim().rsplit(' ').next().expect("an address");
    Running {
        address: address.to_owned(),
        process,
    }
}

fn serving(database: &OwnDatabase) -> Running {
    let mut serve = database.vauban("serve");
    serve
        .env("VAUBAN_OCI_ENABLED", "true")
        .env("VAUBAN_TOKEN_SIGNING_KEYS", SIGNING_KEYS)
        .env_remove("VAUBAN_REPOSITORIES");
    running(serve)
}

/// A client of the registry, presenting one bearer token.
#[derive(Clone)]
struct Client {
    address: String,
    bearer: String,
}

impl Client {
    fn asks(&self, method: &str, path: &str, media_type: &str, body: &str) -> String {
        let mut stream = TcpStream::connect(&self.address).expect("serve accepts");
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: {media_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.address,
            self.bearer,
            body.len()
        )
        .expect("the request is sent");
        let mut answer = String::new();
        stream.read_to_string(&mut answer).expect("serve answers");
        answer
    }

    fn sends(&self, method: &str, path: &str, media_type: &str, body: &str) {
        let answer = self.asks(method, path, media_type, body);
        assert!(answer.starts_with("HTTP/1.1 201"), "{answer}");
    }

    /// Completes once `serve` holds a pull.
    fn sees_a_pull_held(&self) {
        let asked = Instant::now();
        while asked.elapsed() < Duration::from_secs(10) {
            let metrics = self.asks("GET", "/metrics", JSON, "");
            if metrics.contains("\nvauban_pulls_waiting 1\n") {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("no pull is held");
    }

    /// What pulling `path` is answered when `work` only starts once the pull is held.
    fn pulls_before_work_starts(&self, path: &str, database: &OwnDatabase) -> String {
        let (client, path) = (self.clone(), path.to_owned());
        let pull = std::thread::spawn(move || client.asks("GET", &path, JSON, ""));
        self.sees_a_pull_held();
        let _work = running(database.vauban("work"));
        pull.join().expect("the pull is answered")
    }
}

/// A client that may read and write a repository of `ecosystem` that enforces policy.
async fn enforcing(database: &OwnDatabase, ecosystem: &str, serve: &Running) -> (String, Client) {
    let pool = database.pool().await;
    let (repository, principal, token) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    let name = format!("team/{ecosystem}");
    sqlx::query(
        "INSERT INTO repository (id, name, kind, ecosystem, is_immutable, is_enforcement_enabled)
         VALUES ($1, $2, 'local', $3, false, true)",
    )
    .bind(repository)
    .bind(&name)
    .bind(ecosystem)
    .execute(&pool)
    .await
    .expect("a repository is insertable");
    sqlx::query("INSERT INTO principal (id, name) VALUES ($1, 'publisher')")
        .bind(principal)
        .execute(&pool)
        .await
        .expect("a principal is insertable");
    sqlx::query(
        "INSERT INTO token (id, owner_id, name, kind, secret_hash, expires_at)
         VALUES ($1, $2, 'held', 'personal', $3, now() + interval '1 hour')",
    )
    .bind(token)
    .bind(principal)
    .bind(token.as_bytes().to_vec())
    .execute(&pool)
    .await
    .expect("a token is insertable");
    let publisher = || Holder::Named("publisher".to_owned());
    declare_repository_grants(
        &PostgresPrincipals::new(pool.clone()),
        &PostgresGrants::new(pool.clone()),
        Resource::repository(repository),
        &[(Action::Read, publisher()), (Action::Write, publisher())],
    )
    .await
    .expect("the grants are declared");
    let keys: SigningKeys = SIGNING_KEYS.parse().expect("signing keys");
    let client = Client {
        address: serve.address.clone(),
        bearer: keys.issue(PrincipalId::from_uuid(principal), Some(token)),
    };
    (name, client)
}

/// Nothing these artefacts hold is recognised, which the default policy refuses once it is known.
fn is_refused_by_the_default_policy(answer: &str) -> bool {
    answer.starts_with("HTTP/1.1 403") && answer.contains("known-composition")
}

fn digest_of(content: &str) -> String {
    let hash = Sha256::digest(content.as_bytes());
    let hex: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("sha256:{hex}")
}

#[tokio::test]
async fn an_npm_tarball_pulled_before_it_is_evaluated_is_decided_by_its_verdict_once_it_is() {
    let database = OwnDatabase::migrated().await;
    let serve = serving(&database);
    let (repository, npm) = enforcing(&database, "npm", &serve).await;
    npm.sends(
        "PUT",
        &format!("/npm/{repository}/left-pad"),
        JSON,
        PUBLISHED,
    );

    let answer = npm.pulls_before_work_starts(
        &format!("/npm/{repository}/left-pad/-/left-pad-1.0.0.tgz"),
        &database,
    );

    assert!(is_refused_by_the_default_policy(&answer), "{answer}");
}

#[tokio::test]
async fn an_image_pulled_before_it_is_evaluated_is_decided_by_its_verdict_once_it_is() {
    let database = OwnDatabase::migrated().await;
    let serve = serving(&database);
    let (repository, docker) = enforcing(&database, "oci", &serve).await;
    let config =
        r#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}"#;
    let config_digest = digest_of(config);
    let manifest = format!(
        r#"{{"schemaVersion":2,"mediaType":"{IMAGE_MANIFEST}","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{config_digest}","size":{}}},"layers":[]}}"#,
        config.len()
    );
    let uploads = format!("/v2/{repository}/blobs/uploads/?digest={config_digest}");
    docker.sends("POST", &uploads, "application/octet-stream", config);
    let pulled = format!("/v2/{repository}/manifests/1.0.0");
    docker.sends("PUT", &pulled, IMAGE_MANIFEST, &manifest);

    let answer = docker.pulls_before_work_starts(&pulled, &database);

    assert!(is_refused_by_the_default_policy(&answer), "{answer}");
}

#[tokio::test]
async fn an_image_is_judged_and_its_pull_decided_whatever_its_config_declares() {
    let database = OwnDatabase::migrated().await;
    let serve = serving(&database);
    let (repository, docker) = enforcing(&database, "oci", &serve).await;
    let config =
        r#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}"#;
    let config_digest = digest_of(config);
    let manifest = format!(
        r#"{{"schemaVersion":2,"mediaType":"{IMAGE_MANIFEST}","config":{{"mediaType":"application/vnd.example.settings+json","digest":"{config_digest}","size":{}}},"layers":[]}}"#,
        config.len()
    );
    let uploads = format!("/v2/{repository}/blobs/uploads/?digest={config_digest}");
    docker.sends("POST", &uploads, "application/octet-stream", config);
    let pulled = format!("/v2/{repository}/manifests/1.0.0");
    docker.sends("PUT", &pulled, IMAGE_MANIFEST, &manifest);

    let answer = docker.pulls_before_work_starts(&pulled, &database);

    assert!(is_refused_by_the_default_policy(&answer), "{answer}");
}
