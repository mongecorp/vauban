//! Garbage collection: unreferenced blobs past the grace window go, nothing reachable does (SAD §6.6).

#[allow(dead_code, reason = "this file needs only the blob maker")]
use crate::support;

use std::time::Duration;

use sqlx::PgPool;
use tempfile::TempDir;
use tokio::sync::{Mutex, MutexGuard};
use vauban_storage::application::port::BlobLedger;
use vauban_storage::contract::{BlobStore, Digest};
use vauban_storage::domain::collect_garbage;
use vauban_storage::infrastructure::blob_ledger::PostgresBlobLedger;
use vauban_storage::infrastructure::custody::Custody;
use vauban_storage::infrastructure::filesystem::FilesystemBlobStore;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const NO_GRACE: Duration = Duration::ZERO;
const AN_HOUR: Duration = Duration::from_secs(3600);

/// Collections sweep the whole table, so these tests take turns.
static ONE_COLLECTION_AT_A_TIME: Mutex<()> = Mutex::const_new(());

struct Fixture {
    custody: Custody<FilesystemBlobStore>,
    ledger: PostgresBlobLedger,
    pool: PgPool,
    _root: TempDir,
    _turn: MutexGuard<'static, ()>,
}

impl Fixture {
    async fn start() -> Self {
        let turn = ONE_COLLECTION_AT_A_TIME.lock().await;
        let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
        let pool = PgPool::connect(&url)
            .await
            .expect("the migrated database `just up` starts");
        let root = TempDir::new().expect("a temporary directory");
        let store = FilesystemBlobStore::open(root.path(), 1)
            .await
            .expect("one replica");
        Self {
            custody: Custody::new(store, pool.clone()),
            ledger: PostgresBlobLedger::new(pool.clone()),
            pool,
            _root: root,
            _turn: turn,
        }
    }

    async fn durable_blob(&self) -> Digest {
        let (digest, content) = support::blob(1024);
        self.custody.put(&digest, content.as_slice()).await.unwrap();
        digest
    }

    async fn mark_referenced(&self, digest: &Digest) {
        sqlx::query(
            "UPDATE blob SET reference_count = 1, unreferenced_since = NULL WHERE digest = $1",
        )
        .bind(digest.to_string())
        .execute(&self.pool)
        .await
        .unwrap();
    }

    async fn mark_being_collected(&self, digest: &Digest) {
        sqlx::query("UPDATE blob SET is_deleting = true WHERE digest = $1")
            .bind(digest.to_string())
            .execute(&self.pool)
            .await
            .unwrap();
    }

    async fn is_recorded(&self, digest: &Digest) -> bool {
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM blob WHERE digest = $1)")
            .bind(digest.to_string())
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn collects_an_unreferenced_blob_past_the_grace_window() {
    let fixture = Fixture::start().await;
    let digest = fixture.durable_blob().await;
    let collection = collect_garbage(&fixture.ledger, &fixture.custody, NO_GRACE).await;
    assert!(collection.failures.is_empty(), "{:?}", collection.failures);
    assert!(!fixture.custody.exists(&digest).await.unwrap());
    assert!(!fixture.is_recorded(&digest).await);
}

#[tokio::test]
async fn spares_an_unreferenced_blob_inside_the_grace_window() {
    let fixture = Fixture::start().await;
    let digest = fixture.durable_blob().await;
    collect_garbage(&fixture.ledger, &fixture.custody, AN_HOUR).await;
    assert!(fixture.custody.exists(&digest).await.unwrap());
}

#[tokio::test]
async fn spares_a_referenced_blob() {
    let fixture = Fixture::start().await;
    let digest = fixture.durable_blob().await;
    fixture.mark_referenced(&digest).await;
    collect_garbage(&fixture.ledger, &fixture.custody, NO_GRACE).await;
    assert!(fixture.custody.exists(&digest).await.unwrap());
    assert!(fixture.is_recorded(&digest).await);
}

#[tokio::test]
async fn finishes_a_collection_interrupted_after_its_claim() {
    let fixture = Fixture::start().await;
    let digest = fixture.durable_blob().await;
    fixture.mark_being_collected(&digest).await;
    collect_garbage(&fixture.ledger, &fixture.custody, AN_HOUR).await;
    assert!(!fixture.custody.exists(&digest).await.unwrap());
    assert!(!fixture.is_recorded(&digest).await);
}

#[tokio::test]
async fn will_not_claim_a_blob_referenced_after_it_was_listed() {
    let fixture = Fixture::start().await;
    let digest = fixture.durable_blob().await;
    let cutoff = std::time::SystemTime::now();
    assert!(
        fixture
            .ledger
            .collectable(cutoff)
            .await
            .unwrap()
            .contains(&digest)
    );
    fixture.mark_referenced(&digest).await;
    assert!(!fixture.ledger.claim(&digest, cutoff).await.unwrap());
}
