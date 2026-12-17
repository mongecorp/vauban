//! The npm protocol `serve` answers at `/npm`, for the npm repositories the registry keeps.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};

use sqlx::PgPool;
use uuid::Uuid;
use vauban_identity::application::{Holder, declare_repository_grants};
use vauban_identity::infrastructure::postgres::{PostgresGrants, PostgresPrincipals};
use vauban_identity_contract::{Action, Resource};

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const SIGNING_KEYS: &str = "npm=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned())
}

struct Serving {
    process: Child,
    address: String,
}

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn serving() -> Serving {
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
    Serving { process, address }
}

fn get(address: &str, path: &str) -> String {
    let mut stream = TcpStream::connect(address).expect("serve accepts");
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n"
    )
    .expect("the request is sent");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).expect("serve answers");
    answer
}

/// A repository of `ecosystem` that anyone may read, kept as a declaration would keep it.
async fn readable_by_anyone(ecosystem: &str) -> String {
    let pool = PgPool::connect(&database_url())
        .await
        .expect("the migrated database `just up` starts");
    let (id, name) = (Uuid::now_v7(), format!("npm/{}", Uuid::now_v7().simple()));
    sqlx::query(
        "INSERT INTO repository (id, name, kind, ecosystem, is_immutable)
         VALUES ($1, $2, 'local', $3, false)",
    )
    .bind(id)
    .bind(&name)
    .bind(ecosystem)
    .execute(&pool)
    .await
    .expect("a repository is insertable");
    declare_repository_grants(
        &PostgresPrincipals::new(pool.clone()),
        &PostgresGrants::new(pool.clone()),
        Resource::repository(id),
        &[(Action::Read, Holder::Anyone)],
    )
    .await
    .expect("the grants are declared");
    name
}

#[tokio::test]
async fn an_npm_repository_answers_npm_s_ping() {
    let repository = readable_by_anyone("npm").await;
    let serving = serving();

    let answer = get(&serving.address, &format!("/npm/{repository}/-/ping"));

    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(answer.ends_with("{}"), "{answer}");
}

#[tokio::test]
async fn an_oci_repository_is_no_npm_repository() {
    let repository = readable_by_anyone("oci").await;
    let serving = serving();

    let answer = get(&serving.address, &format!("/npm/{repository}/-/ping"));

    assert!(!answer.starts_with("HTTP/1.1 200"), "{answer}");
}
