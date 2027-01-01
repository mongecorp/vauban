//! A warm read of a remote npm repository over the real store: a package its upstream lists a
//! thousand versions of, a hundred of them held, read from the document kept, and a held
//! tarball's download decided, within their budgets.

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;
use vauban_identity_contract::{Action, Caller};
use vauban_policy_contract::{Enforcement, PullDecision, PulledArtefact};
use vauban_registry::application::port::{Access, Asking, RepositoryAccess};
use vauban_registry::application::{
    DownloadPlaces, Downloaded, PackageDownload, PackagePullThrough, PackageReading,
};
use vauban_registry::domain::{Repository, RepositoryName};
use vauban_registry::infrastructure::npm_upstream::HttpPackageUpstream;
use vauban_registry::infrastructure::postgres::{
    PostgresPackageVersions, PostgresRepositories, PostgresUpstreamPackuments,
};
use vauban_storage::contract::{Blob, BlobStore, BlobStoreError, Digest, Stored};

use crate::percentile::p95;

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const MIGRATION: &str = "postgres://vauban_migration:migration_pw@localhost:5432/vauban";
const REPOSITORY: Uuid = Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_e9d1);
const NAME: &str = "budget/npmjs";
const LISTED: usize = 1_000;
const HELD: usize = 100;
const READS: usize = 100;
const VERSIONS_READ_BUDGET: Duration = Duration::from_millis(100);
const DOWNLOAD_DECISION_BUDGET: Duration = Duration::from_millis(10);

async fn connected(setting: &str, default: &str) -> PgPool {
    let url = std::env::var(setting).unwrap_or_else(|_| default.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// `left-pad` as an upstream lists [`LISTED`] versions of it, each with a readme as real
/// documents carry one.
fn listed_document() -> Value {
    let versions: serde_json::Map<String, Value> = (0..LISTED)
        .map(|n| {
            let version = format!("1.0.{n}");
            let document = json!({
                "name": "left-pad",
                "version": version,
                "description": "String left pad",
                "readme": "x".repeat(1_400),
                "dist": {
                    "tarball": format!("https://registry.invalid/left-pad/-/left-pad-{version}.tgz"),
                    "integrity": format!("sha512-{n:0>86}=="),
                },
            });
            (version, document)
        })
        .collect();
    json!({ "name": "left-pad", "dist-tags": { "latest": "1.0.999" }, "versions": versions })
}

/// A remote npm repository keeping `left-pad`'s document fresh, a hundred of its versions held;
/// kept once, so every run after the first finds it.
async fn a_remote_keeping_left_pad() {
    let migration = connected("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION).await;
    let kept: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM repository WHERE id = $1)")
        .bind(REPOSITORY)
        .fetch_one(&migration)
        .await
        .expect("the repositories are readable");
    if kept {
        return;
    }
    let mut transaction = migration.begin().await.expect("a transaction");
    sqlx::query(
        "INSERT INTO repository (id, name, kind, ecosystem, is_immutable, upstream)
         VALUES ($1, $2, 'remote', 'npm', false, 'https://registry.invalid')",
    )
    .bind(REPOSITORY)
    .bind(NAME)
    .execute(&mut *transaction)
    .await
    .expect("the remote is kept");
    sqlx::query(
        "INSERT INTO upstream_packument (repository_id, package, document, fetched_at)
         VALUES ($1, 'left-pad', $2, now() + interval '100 years')",
    )
    .bind(REPOSITORY)
    .bind(listed_document())
    .execute(&mut *transaction)
    .await
    .expect("the document is kept");
    for statement in [
        "INSERT INTO artefact (id, digest)
         SELECT gen_random_uuid(), format('sha256:e9d1%s', lpad(to_hex(n), 60, '0'))
         FROM generate_series(1, $2) AS n",
        "INSERT INTO package_version
           (repository_id, package, version, artefact_id, integrity, metadata, published_by)
         SELECT $1, 'left-pad', format('1.0.%s', n - 1), a.id, 'sha512-held',
                jsonb_build_object('name', 'left-pad', 'version', format('1.0.%s', n - 1)), $1
         FROM (SELECT id, row_number() OVER (ORDER BY digest) AS n
                 FROM artefact WHERE digest LIKE 'sha256:e9d1%') a",
    ] {
        sqlx::query(statement)
            .bind(REPOSITORY)
            .bind(HELD as i64)
            .execute(&mut *transaction)
            .await
            .expect("the held versions are kept");
    }
    transaction.commit().await.expect("the remote is kept");
    sqlx::query("ANALYZE upstream_packument, package_version")
        .execute(&migration)
        .await
        .expect("the planner learns the new rows");
}

/// Anyone may read anything: the budget is the reading's, not authorisation's.
#[derive(Clone)]
struct Anyone;

impl RepositoryAccess for Anyone {
    async fn caller(&self, _: Option<&str>) -> Asking {
        Asking::As(Caller::anonymous())
    }

    async fn decide(&self, _: &Caller, _: Action, _: &Repository) -> Access {
        Access::Granted
    }
}

/// Never asked: the remote does not enforce policy.
struct Unenforced;

impl Enforcement for Unenforced {
    async fn on_pull(&self, _: &str, _: Uuid, _: &Digest, _: &impl PulledArtefact) -> PullDecision {
        unreachable!("a repository that does not enforce policy never asks it")
    }
}

/// Answers every tarball at once and empty: the budget is the decision's, not the transfer's.
struct Instant0;

impl BlobStore for Instant0 {
    async fn put(
        &self,
        _: &Digest,
        _: impl tokio::io::AsyncRead + Send + Unpin,
    ) -> Result<Stored, BlobStoreError> {
        unreachable!("a warm download stores nothing")
    }

    async fn get(&self, _: &Digest) -> Result<Option<Blob>, BlobStoreError> {
        Ok(Some(Blob {
            size: 0,
            content: Box::pin(tokio::io::empty()),
        }))
    }

    async fn exists(&self, _: &Digest) -> Result<bool, BlobStoreError> {
        Ok(true)
    }

    async fn delete(&self, _: &Digest) -> Result<(), BlobStoreError> {
        unreachable!("a warm download deletes nothing")
    }
}

fn pull_through(
    pool: &PgPool,
) -> PackagePullThrough<HttpPackageUpstream, PostgresUpstreamPackuments> {
    PackagePullThrough {
        upstream: HttpPackageUpstream::new(),
        packuments: PostgresUpstreamPackuments::new(pool.clone()),
        refresh_after: Duration::from_secs(600),
        places: DownloadPlaces::new(8),
        document_places: DownloadPlaces::new(3),
    }
}

fn name() -> RepositoryName {
    NAME.parse().expect("a repository name")
}

#[tokio::test]
async fn a_warm_read_of_a_package_a_remote_keeps_lists_its_versions_within_its_budget() {
    a_remote_keeping_left_pad().await;
    let pool = connected("DATABASE_URL", APP).await;
    let reading = PackageReading {
        repositories: PostgresRepositories::new(pool.clone()),
        access: Anyone,
        versions: PostgresPackageVersions::new(pool.clone()),
        pull_through: pull_through(&pool),
    };
    let mut took = Vec::new();
    for _ in 0..READS {
        let started = Instant::now();
        let listed = reading
            .versions(&Caller::anonymous(), &name(), "left-pad")
            .await
            .expect("the versions are read");
        took.push(started.elapsed());
        assert_eq!(listed.len(), LISTED);
    }

    let p95 = p95(took);
    assert!(p95 < VERSIONS_READ_BUDGET, "p95 {p95:?}");
}

#[tokio::test]
async fn a_warm_download_of_a_tarball_a_remote_holds_is_decided_within_its_budget() {
    a_remote_keeping_left_pad().await;
    let pool = connected("DATABASE_URL", APP).await;
    let download = PackageDownload {
        repositories: PostgresRepositories::new(pool.clone()),
        access: Anyone,
        versions: PostgresPackageVersions::new(pool.clone()),
        store: Arc::new(Instant0),
        enforcement: Unenforced,
        pull_through: pull_through(&pool),
        trail: crate::unaccounted::Unaccounted,
    };
    let mut took = Vec::new();
    for _ in 0..READS {
        let started = Instant::now();
        let downloaded = download
            .tarball(&Caller::anonymous(), &name(), "left-pad", "1.0.42")
            .await
            .expect("the download is decided");
        took.push(started.elapsed());
        assert!(matches!(downloaded, Downloaded::Served(_)));
    }

    let p95 = p95(took);
    assert!(p95 < DOWNLOAD_DECISION_BUDGET, "p95 {p95:?}");
}
