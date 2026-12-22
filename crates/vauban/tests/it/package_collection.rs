//! A published package version's tarball is held: collection never takes it.

use crate::registry_references::RegistryReferences;
use std::sync::Arc;
use std::time::Duration;
use vauban_registry::infrastructure::postgres::PostgresReferencedBlobs;

use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use tempfile::TempDir;
use vauban_identity_contract::{Action, Caller};
use vauban_registry::application::port::{Access, Asking, RepositoryAccess};
use vauban_registry::application::{PackagePublication, declare_repositories};
use vauban_registry::domain::{PublishedVersion, Repository, RepositoryName};
use vauban_registry::infrastructure::postgres::{PostgresPackageVersions, PostgresRepositories};
use vauban_storage::contract::{BlobStore, Digest};
use vauban_storage::domain::collect_garbage;
use vauban_storage::infrastructure::blob_ledger::PostgresBlobLedger;
use vauban_storage::infrastructure::custody::Custody;
use vauban_storage::infrastructure::filesystem::FilesystemBlobStore;

use crate::unaccounted::Unaccounted;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
/// Long enough that a tarball left unreferenced would be collected.
const PAST_ANY_GRACE: Duration = Duration::from_millis(500);

/// Access is not what this test is about: anyone may do anything.
struct OpenAccess;

impl RepositoryAccess for OpenAccess {
    async fn caller(&self, _: Option<&str>) -> Asking {
        Asking::As(Caller::anonymous())
    }

    async fn decide(&self, _: &Caller, _: Action, _: &Repository) -> Access {
        Access::Granted
    }
}

fn digest_of(content: &[u8]) -> Digest {
    let hex: String = Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}").parse().expect("a digest")
}

#[tokio::test]
async fn collection_leaves_a_published_tarball_in_place() {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    let pool = PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts");
    let root = TempDir::new().expect("a temporary directory");
    let store = Arc::new(Custody::new(
        FilesystemBlobStore::open(root.path(), 1)
            .await
            .expect("one replica"),
        pool.clone(),
    ));
    let repository: RepositoryName = format!("npm/{}", uuid::Uuid::now_v7().simple())
        .parse()
        .expect("a repository name");
    declare_repositories(
        &PostgresRepositories::new(pool.clone()),
        &Unaccounted,
        &[format!("{repository};ecosystem=npm")
            .parse()
            .expect("a declaration")],
    )
    .await
    .expect("declared");
    let tarball = format!("the tarball of {repository}").into_bytes();
    PackagePublication {
        repositories: PostgresRepositories::new(pool.clone()),
        access: OpenAccess,
        store: store.clone(),
        versions: PostgresPackageVersions::new(pool.clone()),
        trail: Unaccounted,
    }
    .publish(
        &Caller::anonymous(),
        &repository,
        PublishedVersion {
            package: "left-pad".to_owned(),
            version: "1.0.0".to_owned(),
            tarball: tarball.clone(),
            integrity: "sha512-as-published".to_owned(),
            metadata: serde_json::json!({}),
            tags: Vec::new(),
        },
    )
    .await
    .expect("published");

    tokio::time::sleep(PAST_ANY_GRACE).await;
    let references = RegistryReferences(PostgresReferencedBlobs::new(pool.clone()));
    collect_garbage(
        &PostgresBlobLedger::new(pool),
        &references,
        &*store,
        Duration::ZERO,
    )
    .await;

    assert!(
        store
            .exists(&digest_of(&tarball))
            .await
            .expect("the store answers")
    );
}
