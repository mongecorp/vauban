//! What `serve` holds in memory while many clients read a large npm package at once, as an install
//! does.

use serde_json::{Value, json};
use vauban_identity_contract::Action;

use crate::served_registry::ServedRegistry;

const REMOTE: &str = "budget/npm-memory";
const READERS: usize = 8;
const VERSIONS: usize = 1_600;
const DEPENDENCIES: usize = 120;
const MEMORY_BUDGET: u64 = 256 * 1024 * 1024;

/// About 8 MiB, most of it short fields, as the documents of packages released every night are.
fn nightly_document() -> Value {
    let dependencies: serde_json::Map<String, Value> = (0..DEPENDENCIES)
        .map(|n| (format!("@nightly/dependency-{n}"), json!("^1.0.0")))
        .collect();
    let versions: serde_json::Map<String, Value> = (0..VERSIONS)
        .map(|n| {
            let version = format!("1.0.{n}");
            let document = json!({
                "name": "nightly",
                "version": version,
                "dependencies": dependencies,
                "dist": {
                    "tarball": format!("https://registry.invalid/nightly/-/nightly-{version}.tgz"),
                    "integrity": format!("sha512-{n:0>86}=="),
                },
            });
            (version, document)
        })
        .collect();
    json!({ "name": "nightly", "dist-tags": { "latest": "1.0.0" }, "versions": versions })
}

async fn a_remote_keeping_the_nightly_document() -> ServedRegistry {
    let registry = ServedRegistry::holding(&[REMOTE]).await;
    registry.lets_its_holder(Action::Read).await;
    let pool = registry.database.pool().await;
    sqlx::query(
        "UPDATE repository SET kind = 'remote', ecosystem = 'npm', upstream = 'https://registry.invalid'
          WHERE name = $1",
    )
    .bind(REMOTE)
    .execute(&pool)
    .await
    .expect("the repository is a remote");
    sqlx::query(
        "INSERT INTO upstream_packument (repository_id, package, document)
         SELECT id, 'nightly', $2 FROM repository WHERE name = $1",
    )
    .bind(REMOTE)
    .bind(nightly_document())
    .execute(&pool)
    .await
    .expect("the document is kept");
    registry
}

#[tokio::test]
async fn many_readers_of_a_large_package_at_once_keep_serve_within_its_memory_budget() {
    let registry = a_remote_keeping_the_nightly_document().await;

    std::thread::scope(|readers| {
        for _ in 0..READERS {
            readers.spawn(|| {
                let path = format!("/npm/{REMOTE}/nightly");
                let answer = registry.asks("GET", &path, "application/json", b"");
                assert_eq!(answer.status, 200, "{}", answer.body);
            });
        }
    });

    let peak = registry.peak_memory();
    assert!(peak < MEMORY_BUDGET, "peak {} MiB", peak / 1024 / 1024);
}
