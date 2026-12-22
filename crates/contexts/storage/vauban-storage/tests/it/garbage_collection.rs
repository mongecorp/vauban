//! Garbage collection: unreferenced blobs past the grace window go, nothing reachable does.

#[allow(dead_code, reason = "this file needs only the blob maker")]
use crate::support;

use std::time::Duration;

use sqlx::PgPool;
use tempfile::TempDir;
use tokio::sync::{Mutex, MutexGuard};
use vauban_storage::application::port::{BlobLedger, BlobReferences, BlobReferencesError};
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

/// Every blob is held by these repositories, or by no one can tell which.
struct Held(Option<Vec<String>>);

impl Held {
    fn by(repositories: &[&str]) -> Self {
        Self(Some(repositories.iter().map(ToString::to_string).collect()))
    }
}

impl BlobReferences for Held {
    async fn holders(&self, _: &Digest) -> Result<Vec<String>, BlobReferencesError> {
        self.0
            .clone()
            .ok_or_else(|| BlobReferencesError("no answer".into()))
    }
}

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

    async fn is_being_collected(&self, digest: &Digest) -> bool {
        sqlx::query_scalar("SELECT is_deleting FROM blob WHERE digest = $1")
            .bind(digest.to_string())
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    /// Collects without grace, and answers why `digest` was not.
    async fn why_not_collected(&self, references: &Held, digest: &Digest) -> Option<String> {
        let collection = collect_garbage(&self.ledger, references, &self.custody, NO_GRACE).await;
        let mut failures = collection.failures.into_iter();
        failures
            .find(|(blob, _)| blob.as_ref() == Some(digest))
            .map(|(_, reason)| reason)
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
    let collection =
        collect_garbage(&fixture.ledger, &Held::by(&[]), &fixture.custody, NO_GRACE).await;
    assert!(collection.failures.is_empty(), "{:?}", collection.failures);
    assert!(!fixture.custody.exists(&digest).await.unwrap());
    assert!(!fixture.is_recorded(&digest).await);
}

#[tokio::test]
async fn spares_an_unreferenced_blob_inside_the_grace_window() {
    let fixture = Fixture::start().await;
    let digest = fixture.durable_blob().await;
    collect_garbage(&fixture.ledger, &Held::by(&[]), &fixture.custody, AN_HOUR).await;
    assert!(fixture.custody.exists(&digest).await.unwrap());
}

#[tokio::test]
async fn spares_a_referenced_blob() {
    let fixture = Fixture::start().await;
    let digest = fixture.durable_blob().await;
    fixture.mark_referenced(&digest).await;
    collect_garbage(&fixture.ledger, &Held::by(&[]), &fixture.custody, NO_GRACE).await;
    assert!(fixture.custody.exists(&digest).await.unwrap());
    assert!(fixture.is_recorded(&digest).await);
}

#[tokio::test]
async fn finishes_a_collection_interrupted_after_its_claim() {
    let fixture = Fixture::start().await;
    let digest = fixture.durable_blob().await;
    fixture.mark_being_collected(&digest).await;
    collect_garbage(&fixture.ledger, &Held::by(&[]), &fixture.custody, AN_HOUR).await;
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

#[tokio::test]
async fn spares_a_blob_something_holds_though_its_count_says_none() {
    let fixture = Fixture::start().await;
    let digest = fixture.durable_blob().await;

    let why = fixture
        .why_not_collected(&Held::by(&["team/app"]), &digest)
        .await;

    assert_eq!(
        why.as_deref(),
        Some("counted as unreferenced, yet held by team/app")
    );
    assert!(fixture.custody.exists(&digest).await.unwrap());
    assert!(!fixture.is_being_collected(&digest).await);
}

#[tokio::test]
async fn deletes_nothing_when_no_one_can_tell_what_holds_it() {
    let fixture = Fixture::start().await;
    let digest = fixture.durable_blob().await;

    let why = fixture.why_not_collected(&Held(None), &digest).await;

    assert!(why.is_some());
    assert!(fixture.custody.exists(&digest).await.unwrap());
    assert!(!fixture.is_being_collected(&digest).await);
}

#[tokio::test]
async fn gives_back_a_claimed_blob_that_is_counted_again() {
    let fixture = Fixture::start().await;
    let digest = fixture.durable_blob().await;
    fixture.mark_referenced(&digest).await;
    fixture.mark_being_collected(&digest).await;

    let why = fixture
        .why_not_collected(&Held::by(&["team/app"]), &digest)
        .await;

    assert_eq!(why, None);
    assert!(!fixture.is_being_collected(&digest).await);
}

#[tokio::test]
async fn tells_who_holds_a_blob_whose_content_is_gone() {
    let fixture = Fixture::start().await;
    let digest = fixture.durable_blob().await;
    fixture.mark_referenced(&digest).await;
    fixture.mark_being_collected(&digest).await;
    fixture.custody.delete(&digest).await.unwrap();

    let why = fixture
        .why_not_collected(&Held::by(&["team/app", "team/web"]), &digest)
        .await;

    assert_eq!(
        why.as_deref(),
        Some("its content is gone, yet it is held by team/app, team/web: push it there again")
    );
    assert!(fixture.is_being_collected(&digest).await);
    sqlx::query("DELETE FROM blob WHERE digest = $1")
        .bind(digest.to_string())
        .execute(&fixture.pool)
        .await
        .unwrap();
}
