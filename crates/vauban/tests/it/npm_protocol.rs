//! The npm protocol `serve` answers at `/npm`, for the npm repositories the registry keeps.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};

use sqlx::PgPool;
use uuid::Uuid;
use vauban_identity::application::{Holder, declare_repository_grants};
use vauban_identity::domain::TokenSecret;
use vauban_identity::infrastructure::postgres::{PostgresGrants, PostgresPrincipals};
use vauban_identity::infrastructure::registry_token::SigningKeys;
use vauban_identity_contract::{Action, PrincipalId, Resource};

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
    exchange(address, "GET", path, "", "")
}

fn exchange(address: &str, method: &str, path: &str, bearer: &str, body: &str) -> String {
    let mut stream = TcpStream::connect(address).expect("serve accepts");
    let authorization = match bearer {
        "" => String::new(),
        bearer => format!("Authorization: Bearer {bearer}\r\n"),
    };
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\n{authorization}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .expect("the request is sent");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).expect("serve answers");
    answer
}

/// A repository of `ecosystem` that anyone may read, kept as a declaration would keep it.
async fn readable_by_anyone(ecosystem: &str) -> String {
    kept_for(ecosystem, &[(Action::Read, Holder::Anyone)]).await
}

/// A principal holding a live Vauban token, and the bearer token that presents it.
async fn token_holder() -> (String, String) {
    let pool = PgPool::connect(&database_url())
        .await
        .expect("the migrated database `just up` starts");
    let (principal, token) = (Uuid::now_v7(), Uuid::now_v7());
    let name = format!("publisher-{}", principal.simple());
    sqlx::query("INSERT INTO principal (id, name) VALUES ($1, $2)")
        .bind(principal)
        .bind(&name)
        .execute(&pool)
        .await
        .expect("a principal is insertable");
    sqlx::query(
        "INSERT INTO token (id, owner_id, name, kind, secret_hash, expires_at)
         VALUES ($1, $2, 'npm', 'personal', $3, now() + interval '1 hour')",
    )
    .bind(token)
    .bind(principal)
    .bind(token.as_bytes().to_vec())
    .execute(&pool)
    .await
    .expect("a token is insertable");
    let keys: SigningKeys = SIGNING_KEYS.parse().expect("signing keys");
    let bearer = keys.issue(PrincipalId::from_uuid(principal), Some(token));
    (name, bearer)
}

/// A principal holding a live Vauban token, and that token's secret as `.npmrc` keeps it.
async fn secret_holder() -> (String, String) {
    let pool = PgPool::connect(&database_url())
        .await
        .expect("the migrated database `just up` starts");
    let (principal, token, secret) = (Uuid::now_v7(), Uuid::now_v7(), TokenSecret::generate());
    let name = format!("npmrc-{}", principal.simple());
    sqlx::query("INSERT INTO principal (id, name) VALUES ($1, $2)")
        .bind(principal)
        .bind(&name)
        .execute(&pool)
        .await
        .expect("a principal is insertable");
    sqlx::query(
        "INSERT INTO token (id, owner_id, name, kind, secret_hash, expires_at)
         VALUES ($1, $2, 'npmrc', 'personal', $3, now() + interval '1 hour')",
    )
    .bind(token)
    .bind(principal)
    .bind(secret.hash().0.to_vec())
    .execute(&pool)
    .await
    .expect("a token is insertable");
    (name, secret.to_text())
}

/// A repository of `ecosystem` on which each holder may do its action.
async fn kept_for(ecosystem: &str, grants: &[(Action, Holder)]) -> String {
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
        grants,
    )
    .await
    .expect("the grants are declared");
    name
}

#[tokio::test]
async fn answers_npm_s_ping_without_credentials_even_where_nobody_may_read() {
    let repository = kept_for("npm", &[]).await;
    let serving = serving();

    let answer = get(&serving.address, &format!("/npm/{repository}/-/ping"));

    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(answer.ends_with("{}"), "{answer}");
}

#[tokio::test]
async fn an_oci_repository_is_no_npm_repository() {
    let repository = readable_by_anyone("oci").await;
    let serving = serving();

    let answer = get(&serving.address, &format!("/npm/{repository}/left-pad"));

    assert!(!answer.starts_with("HTTP/1.1 200"), "{answer}");
}

#[tokio::test]
async fn keeps_a_published_version_s_integrity_exactly_as_npm_sent_it() {
    let (publisher, bearer) = token_holder().await;
    let repository = kept_for(
        "npm",
        &[
            (Action::Read, Holder::Named(publisher.clone())),
            (Action::Write, Holder::Named(publisher)),
        ],
    )
    .await;
    let integrity = "sha512-m3HSJL1i83hdltRq0+o9czGb+8KJDKra4t/3JRlnPKcjI8PZm6XBHXx6zG4UuMXaDEZjR1wuXDre9G9zvN7AQw==";
    let publication = serde_json::json!({
        "name": "left-pad",
        "versions": { "1.0.0": {
            "name": "left-pad",
            "version": "1.0.0",
            "dist": { "integrity": integrity }
        }},
        "_attachments": { "left-pad-1.0.0.tgz": { "data": "aGVsbG8=", "length": 5 } }
    });
    let serving = serving();

    let answer = exchange(
        &serving.address,
        "PUT",
        &format!("/npm/{repository}/left-pad"),
        &bearer,
        &publication.to_string(),
    );

    assert!(answer.starts_with("HTTP/1.1 201"), "{answer}");
    let pool = PgPool::connect(&database_url())
        .await
        .expect("the migrated database `just up` starts");
    let kept: String = sqlx::query_scalar(
        "SELECT package_version.integrity FROM package_version
         JOIN repository ON repository.id = package_version.repository_id
         WHERE repository.name = $1 AND package = 'left-pad' AND version = '1.0.0'",
    )
    .bind(&repository)
    .fetch_one(&pool)
    .await
    .expect("the version is kept");
    assert_eq!(kept, integrity);
}

#[tokio::test]
async fn serves_a_published_version_s_integrity_as_published_and_its_tarball_at_vauban() {
    let (publisher, bearer) = token_holder().await;
    let repository = kept_for(
        "npm",
        &[
            (Action::Read, Holder::Named(publisher.clone())),
            (Action::Write, Holder::Named(publisher)),
        ],
    )
    .await;
    let integrity = "sha512-m3HSJL1i83hdltRq0+o9czGb+8KJDKra4t/3JRlnPKcjI8PZm6XBHXx6zG4UuMXaDEZjR1wuXDre9G9zvN7AQw==";
    let publication = serde_json::json!({
        "name": "left-pad",
        "versions": { "1.0.0": {
            "name": "left-pad",
            "version": "1.0.0",
            "dist": { "integrity": integrity }
        }},
        "_attachments": { "left-pad-1.0.0.tgz": { "data": "aGVsbG8=", "length": 5 } }
    });
    let serving = serving();
    let path = format!("/npm/{repository}/left-pad");
    exchange(
        &serving.address,
        "PUT",
        &path,
        &bearer,
        &publication.to_string(),
    );

    let answer = exchange(&serving.address, "GET", &path, &bearer, "");

    let (_, body) = answer.split_once("\r\n\r\n").expect("a body");
    let packument: serde_json::Value = serde_json::from_str(body).expect("a packument");
    assert_eq!(
        packument["versions"]["1.0.0"]["dist"],
        serde_json::json!({
            "integrity": integrity,
            "tarball": format!(
                "http://{}/npm/{repository}/left-pad/-/left-pad-1.0.0.tgz",
                serving.address
            )
        })
    );
}

#[tokio::test]
async fn serves_a_published_tarball_s_bytes_to_npm_install() {
    let (publisher, bearer) = token_holder().await;
    let repository = kept_for(
        "npm",
        &[
            (Action::Read, Holder::Named(publisher.clone())),
            (Action::Write, Holder::Named(publisher)),
        ],
    )
    .await;
    let integrity = "sha512-m3HSJL1i83hdltRq0+o9czGb+8KJDKra4t/3JRlnPKcjI8PZm6XBHXx6zG4UuMXaDEZjR1wuXDre9G9zvN7AQw==";
    let publication = serde_json::json!({
        "name": "left-pad",
        "versions": { "1.0.0": {
            "name": "left-pad",
            "version": "1.0.0",
            "dist": { "integrity": integrity }
        }},
        "_attachments": { "left-pad-1.0.0.tgz": { "data": "aGVsbG8=", "length": 5 } }
    });
    let serving = serving();
    exchange(
        &serving.address,
        "PUT",
        &format!("/npm/{repository}/left-pad"),
        &bearer,
        &publication.to_string(),
    );

    let answer = exchange(
        &serving.address,
        "GET",
        &format!("/npm/{repository}/left-pad/-/left-pad-1.0.0.tgz"),
        &bearer,
        "",
    );

    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(answer.ends_with("\r\n\r\nhello"), "{answer}");
}

#[tokio::test]
async fn publishes_installs_and_answers_whoami_with_a_vauban_token_as_npmrc_keeps_it() {
    let (publisher, secret) = secret_holder().await;
    let repository = kept_for(
        "npm",
        &[
            (Action::Read, Holder::Named(publisher.clone())),
            (Action::Write, Holder::Named(publisher.clone())),
        ],
    )
    .await;
    let integrity = "sha512-m3HSJL1i83hdltRq0+o9czGb+8KJDKra4t/3JRlnPKcjI8PZm6XBHXx6zG4UuMXaDEZjR1wuXDre9G9zvN7AQw==";
    let publication = serde_json::json!({
        "name": "left-pad",
        "versions": { "1.0.0": {
            "name": "left-pad",
            "version": "1.0.0",
            "dist": { "integrity": integrity }
        }},
        "_attachments": { "left-pad-1.0.0.tgz": { "data": "aGVsbG8=", "length": 5 } }
    });
    let serving = serving();

    let published = exchange(
        &serving.address,
        "PUT",
        &format!("/npm/{repository}/left-pad"),
        &secret,
        &publication.to_string(),
    );
    let installed = exchange(
        &serving.address,
        "GET",
        &format!("/npm/{repository}/left-pad/-/left-pad-1.0.0.tgz"),
        &secret,
        "",
    );
    let whoami = exchange(&serving.address, "GET", "/npm/-/whoami", &secret, "");

    assert!(published.starts_with("HTTP/1.1 201"), "{published}");
    assert!(installed.ends_with("\r\n\r\nhello"), "{installed}");
    assert!(
        whoami.ends_with(&format!(r#"{{"username":"{publisher}"}}"#)),
        "{whoami}"
    );
}

#[tokio::test]
async fn refuses_npm_unpublish_and_keeps_serving_the_version() {
    let (publisher, bearer) = token_holder().await;
    let repository = kept_for(
        "npm",
        &[
            (Action::Read, Holder::Named(publisher.clone())),
            (Action::Write, Holder::Named(publisher)),
        ],
    )
    .await;
    let integrity = "sha512-m3HSJL1i83hdltRq0+o9czGb+8KJDKra4t/3JRlnPKcjI8PZm6XBHXx6zG4UuMXaDEZjR1wuXDre9G9zvN7AQw==";
    let publication = serde_json::json!({
        "name": "left-pad",
        "versions": { "1.0.0": {
            "name": "left-pad",
            "version": "1.0.0",
            "dist": { "integrity": integrity }
        }},
        "_attachments": { "left-pad-1.0.0.tgz": { "data": "aGVsbG8=", "length": 5 } }
    });
    let serving = serving();
    exchange(
        &serving.address,
        "PUT",
        &format!("/npm/{repository}/left-pad"),
        &bearer,
        &publication.to_string(),
    );

    let refused = exchange(
        &serving.address,
        "DELETE",
        &format!("/npm/{repository}/left-pad/-rev/1-abc"),
        &bearer,
        "",
    );
    let installed = exchange(
        &serving.address,
        "GET",
        &format!("/npm/{repository}/left-pad/-/left-pad-1.0.0.tgz"),
        &bearer,
        "",
    );

    assert!(refused.starts_with("HTTP/1.1 405"), "{refused}");
    assert!(installed.ends_with("\r\n\r\nhello"), "{installed}");
}

#[tokio::test]
async fn deprecates_a_version_through_serve_and_deprecates_it_no_more_with_an_empty_message() {
    let (publisher, bearer) = token_holder().await;
    let repository = kept_for(
        "npm",
        &[
            (Action::Read, Holder::Named(publisher.clone())),
            (Action::Write, Holder::Named(publisher)),
        ],
    )
    .await;
    let integrity = "sha512-m3HSJL1i83hdltRq0+o9czGb+8KJDKra4t/3JRlnPKcjI8PZm6XBHXx6zG4UuMXaDEZjR1wuXDre9G9zvN7AQw==";
    let version = serde_json::json!({
        "name": "left-pad",
        "version": "1.0.0",
        "dist": { "integrity": integrity }
    });
    let publication = serde_json::json!({
        "name": "left-pad",
        "versions": { "1.0.0": version },
        "_attachments": { "left-pad-1.0.0.tgz": { "data": "aGVsbG8=", "length": 5 } }
    });
    let deprecating = |message: &str| {
        let mut deprecated = version.clone();
        deprecated["deprecated"] = serde_json::json!(message);
        serde_json::json!({ "name": "left-pad", "versions": { "1.0.0": deprecated } }).to_string()
    };
    let serving = serving();
    let packument = format!("/npm/{repository}/left-pad");
    exchange(
        &serving.address,
        "PUT",
        &packument,
        &bearer,
        &publication.to_string(),
    );

    let deprecated = exchange(
        &serving.address,
        "PUT",
        &packument,
        &bearer,
        &deprecating("use right-pad"),
    );
    let read = exchange(&serving.address, "GET", &packument, &bearer, "");
    let installed = exchange(
        &serving.address,
        "GET",
        &format!("/npm/{repository}/left-pad/-/left-pad-1.0.0.tgz"),
        &bearer,
        "",
    );
    exchange(
        &serving.address,
        "PUT",
        &packument,
        &bearer,
        &deprecating(""),
    );
    let cleared = exchange(&serving.address, "GET", &packument, &bearer, "");

    assert!(deprecated.starts_with("HTTP/1.1 200"), "{deprecated}");
    assert!(read.contains(r#""deprecated":"use right-pad""#), "{read}");
    assert!(installed.ends_with("\r\n\r\nhello"), "{installed}");
    assert!(!cleared.contains("deprecated"), "{cleared}");
}

#[tokio::test]
async fn keeps_a_scoped_package_with_its_scope_and_serves_it_encoded_or_raw() {
    let (publisher, bearer) = token_holder().await;
    let repository = kept_for(
        "npm",
        &[
            (Action::Read, Holder::Named(publisher.clone())),
            (Action::Write, Holder::Named(publisher)),
        ],
    )
    .await;
    let integrity = "sha512-m3HSJL1i83hdltRq0+o9czGb+8KJDKra4t/3JRlnPKcjI8PZm6XBHXx6zG4UuMXaDEZjR1wuXDre9G9zvN7AQw==";
    let publication = serde_json::json!({
        "name": "@team/left-pad",
        "versions": { "1.0.0": {
            "name": "@team/left-pad",
            "version": "1.0.0",
            "dist": { "integrity": integrity }
        }},
        "_attachments": { "@team/left-pad-1.0.0.tgz": { "data": "aGVsbG8=", "length": 5 } }
    });
    let serving = serving();

    let published = exchange(
        &serving.address,
        "PUT",
        &format!("/npm/{repository}/@team%2fleft-pad"),
        &bearer,
        &publication.to_string(),
    );
    let packument = exchange(
        &serving.address,
        "GET",
        &format!("/npm/{repository}/@team/left-pad"),
        &bearer,
        "",
    );
    let tarball = exchange(
        &serving.address,
        "GET",
        &format!("/npm/{repository}/@team/left-pad/-/left-pad-1.0.0.tgz"),
        &bearer,
        "",
    );

    assert!(published.starts_with("HTTP/1.1 201"), "{published}");
    assert!(
        packument.contains("\"name\":\"@team/left-pad\""),
        "{packument}"
    );
    assert!(tarball.ends_with("\r\n\r\nhello"), "{tarball}");
    let pool = PgPool::connect(&database_url())
        .await
        .expect("the migrated database `just up` starts");
    let kept: String = sqlx::query_scalar(
        "SELECT package_version.package FROM package_version
         JOIN repository ON repository.id = package_version.repository_id
         WHERE repository.name = $1",
    )
    .bind(&repository)
    .fetch_one(&pool)
    .await
    .expect("the version is kept");
    assert_eq!(kept, "@team/left-pad");
}

#[tokio::test]
async fn sets_lists_and_removes_dist_tags_through_serve() {
    let (publisher, bearer) = token_holder().await;
    let repository = kept_for(
        "npm",
        &[
            (Action::Read, Holder::Named(publisher.clone())),
            (Action::Write, Holder::Named(publisher)),
        ],
    )
    .await;
    let integrity = "sha512-m3HSJL1i83hdltRq0+o9czGb+8KJDKra4t/3JRlnPKcjI8PZm6XBHXx6zG4UuMXaDEZjR1wuXDre9G9zvN7AQw==";
    let publication = serde_json::json!({
        "name": "left-pad",
        "dist-tags": { "next": "1.0.0" },
        "versions": { "1.0.0": {
            "name": "left-pad",
            "version": "1.0.0",
            "dist": { "integrity": integrity }
        }},
        "_attachments": { "left-pad-1.0.0.tgz": { "data": "aGVsbG8=", "length": 5 } }
    });
    let serving = serving();
    let tags = format!("/npm/{repository}/-/package/left-pad/dist-tags");
    let listed = |answer: String| -> serde_json::Value {
        let (_, body) = answer.split_once("\r\n\r\n").expect("a body");
        serde_json::from_str(body).expect("the tags")
    };
    exchange(
        &serving.address,
        "PUT",
        &format!("/npm/{repository}/left-pad"),
        &bearer,
        &publication.to_string(),
    );

    let published = listed(exchange(&serving.address, "GET", &tags, &bearer, ""));
    exchange(
        &serving.address,
        "PUT",
        &format!("{tags}/latest"),
        &bearer,
        "\"1.0.0\"",
    );
    let added = listed(exchange(&serving.address, "GET", &tags, &bearer, ""));
    exchange(
        &serving.address,
        "DELETE",
        &format!("{tags}/next"),
        &bearer,
        "",
    );
    let removed = listed(exchange(&serving.address, "GET", &tags, &bearer, ""));

    assert_eq!(
        (published, added, removed),
        (
            serde_json::json!({ "next": "1.0.0" }),
            serde_json::json!({ "latest": "1.0.0", "next": "1.0.0" }),
            serde_json::json!({ "latest": "1.0.0" })
        )
    );
}

const HELLO_INTEGRITY: &str = "sha512-m3HSJL1i83hdltRq0+o9czGb+8KJDKra4t/3JRlnPKcjI8PZm6XBHXx6zG4UuMXaDEZjR1wuXDre9G9zvN7AQw==";

/// An npm upstream serving `left-pad@1.0.0`, its tarball `hello`; answers its origin.
async fn an_npm_upstream() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a local port");
    let origin = format!("http://{}", listener.local_addr().expect("a bound address"));
    let packument = serde_json::json!({
        "name": "left-pad",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "left-pad",
                "version": "1.0.0",
                "readme": "a long readme an install never reads",
                "dist": {
                    "tarball": format!("{origin}/left-pad/-/left-pad-1.0.0.tgz"),
                    "integrity": HELLO_INTEGRITY
                }
            },
            "1.1.0": {
                "name": "left-pad",
                "version": "1.1.0",
                "dist": {
                    "tarball": format!("{origin}/left-pad/-/left-pad-1.1.0.tgz"),
                    "integrity": "sha512-AAAA"
                }
            }
        },
        "time": { "1.0.0": "2016-03-23T19:20:17.000Z" }
    });
    let router = axum::Router::new()
        .route(
            "/left-pad",
            axum::routing::get(move || async move { axum::Json(packument) }),
        )
        .route(
            "/left-pad/-/left-pad-1.0.0.tgz",
            axum::routing::get(|| async { "hello" }),
        )
        .route(
            "/left-pad/-/left-pad-1.1.0.tgz",
            axum::routing::get(|| async { "hello" }),
        );
    tokio::spawn(async move { axum::serve(listener, router).await });
    origin
}

/// A remote npm repository pulling through from `upstream`, on which each holder may do its
/// action.
async fn a_remote_of(upstream: &str, grants: &[(Action, Holder)]) -> String {
    let pool = PgPool::connect(&database_url())
        .await
        .expect("the migrated database `just up` starts");
    let (id, name) = (Uuid::now_v7(), format!("npmjs/{}", Uuid::now_v7().simple()));
    sqlx::query(
        "INSERT INTO repository (id, name, kind, ecosystem, is_immutable, upstream)
         VALUES ($1, $2, 'remote', 'npm', false, $3)",
    )
    .bind(id)
    .bind(&name)
    .bind(upstream)
    .execute(&pool)
    .await
    .expect("a repository is insertable");
    declare_repository_grants(
        &PostgresPrincipals::new(pool.clone()),
        &PostgresGrants::new(pool.clone()),
        Resource::repository(id),
        grants,
    )
    .await
    .expect("the grants are declared");
    name
}

/// What `serve` answers a GET of `path` that accepts `accept`.
fn get_accepting(address: &str, path: &str, accept: &str) -> String {
    let mut stream = TcpStream::connect(address).expect("serve accepts");
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {address}\r\nAccept: {accept}\r\nConnection: close\r\n\r\n"
    )
    .expect("the request is sent");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).expect("serve answers");
    answer
}

#[tokio::test(flavor = "multi_thread")]
async fn a_remote_answers_npm_install_the_abbreviated_document_of_what_its_upstream_lists() {
    let upstream = an_npm_upstream().await;
    let repository = a_remote_of(&upstream, &[(Action::Read, Holder::Anyone)]).await;
    let serving = serving();

    let answer = get_accepting(
        &serving.address,
        &format!("/npm/{repository}/left-pad"),
        "application/vnd.npm.install-v1+json",
    );

    let (_, body) = answer.split_once("\r\n\r\n").expect("a body");
    let packument: serde_json::Value = serde_json::from_str(body).expect("a packument");
    assert_eq!(
        packument["versions"]["1.0.0"],
        serde_json::json!({
            "name": "left-pad",
            "version": "1.0.0",
            "dist": {
                "integrity": HELLO_INTEGRITY,
                "tarball": format!(
                    "http://{}/npm/{repository}/left-pad/-/left-pad-1.0.0.tgz",
                    serving.address
                )
            }
        })
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_remote_serves_npm_install_the_tarball_it_pulls_through_from_its_upstream() {
    let upstream = an_npm_upstream().await;
    let repository = a_remote_of(&upstream, &[(Action::Read, Holder::Anyone)]).await;
    let serving = serving();

    let answer = get(
        &serving.address,
        &format!("/npm/{repository}/left-pad/-/left-pad-1.0.0.tgz"),
    );

    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(answer.ends_with("\r\n\r\nhello"), "{answer}");
}

#[tokio::test(flavor = "multi_thread")]
async fn refuses_npm_publish_into_a_remote_as_npm_refuses_a_method_a_registry_does_not_allow() {
    let upstream = an_npm_upstream().await;
    let (publisher, bearer) = token_holder().await;
    let repository = a_remote_of(
        &upstream,
        &[
            (Action::Read, Holder::Named(publisher.clone())),
            (Action::Write, Holder::Named(publisher)),
        ],
    )
    .await;
    let publication = serde_json::json!({
        "name": "left-pad",
        "versions": { "9.0.0": {
            "name": "left-pad",
            "version": "9.0.0",
            "dist": { "integrity": HELLO_INTEGRITY }
        }},
        "_attachments": { "left-pad-9.0.0.tgz": { "data": "aGVsbG8=", "length": 5 } }
    });
    let serving = serving();

    let answer = exchange(
        &serving.address,
        "PUT",
        &format!("/npm/{repository}/left-pad"),
        &bearer,
        &publication.to_string(),
    );

    assert!(answer.starts_with("HTTP/1.1 405"), "{answer}");
}

#[tokio::test(flavor = "multi_thread")]
async fn answers_bad_gateway_when_a_remote_s_upstream_cannot_be_reached() {
    let repository = a_remote_of("http://127.0.0.1:1", &[(Action::Read, Holder::Anyone)]).await;
    let serving = serving();

    let answer = get(&serving.address, &format!("/npm/{repository}/left-pad"));

    assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
}

#[tokio::test(flavor = "multi_thread")]
async fn answers_bad_gateway_when_a_remote_s_upstream_serves_a_tarball_its_integrity_contradicts() {
    let upstream = an_npm_upstream().await;
    let repository = a_remote_of(&upstream, &[(Action::Read, Holder::Anyone)]).await;
    let serving = serving();

    let answer = get(
        &serving.address,
        &format!("/npm/{repository}/left-pad/-/left-pad-1.1.0.tgz"),
    );

    assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
}

/// A local npm repository holding `left-pad@1.0.0`, whose tarball is `hello`, that anyone may read.
async fn holding_left_pad(serving: &Serving) -> String {
    let (publisher, bearer) = token_holder().await;
    let repository = kept_for(
        "npm",
        &[
            (Action::Read, Holder::Anyone),
            (Action::Write, Holder::Named(publisher)),
        ],
    )
    .await;
    let publication = serde_json::json!({
        "name": "left-pad",
        "versions": { "1.0.0": {
            "name": "left-pad",
            "version": "1.0.0",
            "dist": { "integrity": "sha512-m3HSJL1i83hdltRq0+o9czGb+8KJDKra4t/3JRlnPKcjI8PZm6XBHXx6zG4UuMXaDEZjR1wuXDre9G9zvN7AQw==" }
        }},
        "_attachments": { "left-pad-1.0.0.tgz": { "data": "aGVsbG8=", "length": 5 } }
    });
    let published = exchange(
        &serving.address,
        "PUT",
        &format!("/npm/{repository}/left-pad"),
        &bearer,
        &publication.to_string(),
    );
    assert!(published.starts_with("HTTP/1.1 201"), "{published}");
    repository
}

/// A virtual npm repository over `member`, that anyone may read.
async fn a_virtual_over(member: &str) -> String {
    let pool = PgPool::connect(&database_url())
        .await
        .expect("the migrated database `just up` starts");
    let (id, name) = (
        Uuid::now_v7(),
        format!("npm-all/{}", Uuid::now_v7().simple()),
    );
    sqlx::query(
        "INSERT INTO repository (id, name, kind, ecosystem, is_immutable, members)
         VALUES ($1, $2, 'virtual', 'npm', false, ARRAY[$3])",
    )
    .bind(id)
    .bind(&name)
    .bind(member)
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

/// What `serve` answers a HEAD of `repository`'s `left-pad@1.0.0` tarball.
fn head_of_left_pad(serving: &Serving, repository: &str) -> String {
    exchange(
        &serving.address,
        "HEAD",
        &format!("/npm/{repository}/left-pad/-/left-pad-1.0.0.tgz"),
        "",
        "",
    )
}

/// Whether `answer` is a 200 with the tarball's length and no body.
fn is_served_without_its_bytes(answer: &str) -> bool {
    answer.starts_with("HTTP/1.1 200")
        && answer
            .to_ascii_lowercase()
            .contains("content-length: 5\r\n")
        && answer.ends_with("\r\n\r\n")
}

#[tokio::test]
async fn answers_head_for_a_local_repository_s_tarball_as_get_does_without_its_bytes() {
    let serving = serving();
    let repository = holding_left_pad(&serving).await;

    let answer = head_of_left_pad(&serving, &repository);

    assert!(is_served_without_its_bytes(&answer), "{answer}");
}

#[tokio::test(flavor = "multi_thread")]
async fn answers_head_for_a_remote_repository_s_tarball_as_get_does_without_its_bytes() {
    let upstream = an_npm_upstream().await;
    let repository = a_remote_of(&upstream, &[(Action::Read, Holder::Anyone)]).await;
    let serving = serving();

    let answer = head_of_left_pad(&serving, &repository);

    assert!(is_served_without_its_bytes(&answer), "{answer}");
}

#[tokio::test]
async fn answers_head_for_a_virtual_repository_s_tarball_as_get_does_without_its_bytes() {
    let serving = serving();
    let member = holding_left_pad(&serving).await;
    let repository = a_virtual_over(&member).await;

    let answer = head_of_left_pad(&serving, &repository);

    assert!(is_served_without_its_bytes(&answer), "{answer}");
}

#[tokio::test]
async fn answers_head_for_a_tarball_never_published_as_get_does() {
    let serving = serving();
    let repository = readable_by_anyone("npm").await;
    let path = format!("/npm/{repository}/left-pad/-/left-pad-1.0.0.tgz");

    let (head, get) = (
        head_of_left_pad(&serving, &repository),
        get(&serving.address, &path),
    );

    assert_eq!(head.lines().next(), get.lines().next(), "{head}\n{get}");
}

#[tokio::test]
async fn answers_head_at_once_for_a_tarball_policy_has_not_judged_in_a_repository_that_enforces_it()
{
    let serving = serving();
    let repository = holding_left_pad(&serving).await;
    let pool = PgPool::connect(&database_url())
        .await
        .expect("the migrated database `just up` starts");
    sqlx::query("UPDATE repository SET is_enforcement_enabled = true WHERE name = $1")
        .bind(&repository)
        .execute(&pool)
        .await
        .expect("the repository enforces policy");
    let started = std::time::Instant::now();

    let answer = head_of_left_pad(&serving, &repository);

    assert!(is_served_without_its_bytes(&answer), "{answer}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "held {:?}",
        started.elapsed()
    );
}
