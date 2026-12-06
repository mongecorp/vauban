use crate::support;
use crate::upload_support;

use tempfile::TempDir;
use vauban_storage::contract::BlobStore;
use vauban_storage::infrastructure::filesystem::{FilesystemBlobStore, FilesystemStoreError};

async fn open() -> (FilesystemBlobStore, TempDir) {
    let root = TempDir::new().expect("a temporary directory");
    let store = FilesystemBlobStore::open(root.path(), 1)
        .await
        .expect("one replica is allowed");
    (store, root)
}

durable_store_specification!(open());
blob_uploads_specification!(open());

#[tokio::test]
async fn refuses_to_open_with_more_than_one_replica() {
    let root = TempDir::new().unwrap();
    let refused = FilesystemBlobStore::open(root.path(), 2).await;
    assert!(matches!(
        refused,
        Err(FilesystemStoreError::MoreThanOneReplica { replicas: 2 })
    ));
}

#[tokio::test]
async fn a_stored_blob_is_read_back_by_a_store_opened_afterwards() {
    let (store, root) = open().await;
    let (digest, content) = support::blob(1024);
    store.put(&digest, content.as_slice()).await.unwrap();
    drop(store);
    let reopened = FilesystemBlobStore::open(root.path(), 1).await.unwrap();
    assert_eq!(support::read_back(&reopened, &digest).await, Some(content));
}

#[tokio::test]
async fn a_refused_blob_leaves_no_file_behind() {
    let (store, root) = open().await;
    let (digest, _) = support::blob(1024);
    let (_, other_content) = support::blob(1024);
    let _ = store.put(&digest, other_content.as_slice()).await;
    let files = walk(root.path());
    assert!(files.is_empty(), "left behind: {files:?}");
}

fn walk(directory: &std::path::Path) -> Vec<std::path::PathBuf> {
    std::fs::read_dir(directory)
        .unwrap()
        .flat_map(|entry| {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path)
            } else {
                vec![path]
            }
        })
        .collect()
}
