//! A store under a memory budget: each transfer holds its share for as long as it lasts.

use crate::support;
use crate::upload_support;

use tempfile::TempDir;
use tokio::io::AsyncReadExt;
use vauban_memory_budget::{MIB, MemoryBudget};
use vauban_storage::contract::{BlobStore, BlobStoreError, BlobUploads};
use vauban_storage::infrastructure::budgeted::Budgeted;
use vauban_storage::infrastructure::filesystem::FilesystemBlobStore;

async fn under(budget: &MemoryBudget) -> (Budgeted<FilesystemBlobStore>, TempDir) {
    let root = TempDir::new().expect("a temporary directory");
    let store = FilesystemBlobStore::open(root.path(), 1)
        .await
        .expect("one replica");
    (Budgeted::new(store, budget.clone()), root)
}

durable_store_specification!(under(&MemoryBudget::of(16 * MIB)));
blob_uploads_specification!(under(&MemoryBudget::of(16 * MIB)));

fn used(budget: &MemoryBudget) -> usize {
    budget.samples()[1].value as usize
}

#[tokio::test]
async fn a_blob_holds_its_share_until_its_reader_lets_it_go() {
    let budget = MemoryBudget::of(16 * MIB);
    let (store, _root) = under(&budget).await;
    let (digest, content) = support::blob(2 * MIB);
    store.put(&digest, content.as_slice()).await.unwrap();

    let mut blob = store.get(&digest).await.unwrap().expect("a blob");
    blob.content.read_u8().await.expect("a byte");
    assert_eq!(used(&budget), MIB);

    drop(blob);
    assert_eq!(used(&budget), 0);
}

#[tokio::test]
async fn a_small_blob_takes_a_small_share() {
    let budget = MemoryBudget::of(16 * MIB);
    let (store, _root) = under(&budget).await;
    let (digest, content) = support::blob(1024);
    store.put(&digest, content.as_slice()).await.unwrap();

    let _blob = store.get(&digest).await.unwrap().expect("a blob");

    assert_eq!(used(&budget), MIB / 8 + 1024);
}

#[tokio::test]
async fn an_upload_no_budget_can_hold_is_refused_as_the_store_being_unavailable() {
    let (store, _root) = under(&MemoryBudget::of(MIB)).await;
    let upload = store.start().await.unwrap();

    let refused = store.append(upload, 0, b"layer".as_slice()).await;

    assert!(matches!(
        refused,
        Err(vauban_storage::contract::UploadError::Store(
            BlobStoreError::Unavailable(_)
        ))
    ));
}
