//! The durable store's specification, run against every adapter.

use sha2::{Digest as _, Sha256};
use tokio::io::AsyncReadExt;
use vauban_storage::application::port::{BlobStore, BlobStoreError, Stored};
use vauban_storage::domain::Digest;

/// Larger than one S3 multipart part, so a store that splits uploads is exercised.
pub const LARGER_THAN_ONE_PART: usize = 20 * 1024 * 1024;

pub fn blob(size: usize) -> (Digest, Vec<u8>) {
    let seed = uuid::Uuid::now_v7().into_bytes();
    let content: Vec<u8> = seed.iter().copied().cycle().take(size.max(16)).collect();
    (digest_of(&content), content)
}

pub fn digest_of(content: &[u8]) -> Digest {
    let hex: String = Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
        .parse()
        .expect("a SHA-256 digest is well formed")
}

pub async fn read_back(store: &impl BlobStore, digest: &Digest) -> Option<Vec<u8>> {
    let mut blob = store.get(digest).await.expect("the store answers")?;
    let mut bytes = Vec::new();
    blob.content
        .read_to_end(&mut bytes)
        .await
        .expect("stored bytes are readable");
    Some(bytes)
}

pub async fn stores_a_blob_and_serves_its_bytes(store: &impl BlobStore) {
    let (digest, content) = blob(1024);
    let stored = store.put(&digest, content.as_slice()).await.unwrap();
    assert_eq!(stored, Stored::Written);
    assert_eq!(read_back(store, &digest).await, Some(content));
}

pub async fn tells_the_size_of_a_blob_it_serves(store: &impl BlobStore) {
    let (digest, content) = blob(1024);
    store.put(&digest, content.as_slice()).await.unwrap();
    let served = store.get(&digest).await.unwrap().expect("the blob is held");
    assert_eq!(served.size, 1024);
}

pub async fn refuses_a_blob_whose_bytes_do_not_match_its_digest(store: &impl BlobStore) {
    let (digest, _) = blob(1024);
    let (_, other_content) = blob(1024);
    let refused = store.put(&digest, other_content.as_slice()).await;
    assert!(matches!(refused, Err(BlobStoreError::DigestMismatch(_))));
    assert!(!store.exists(&digest).await.unwrap());
}

pub async fn refuses_a_large_blob_whose_bytes_do_not_match_its_digest(store: &impl BlobStore) {
    let (digest, _) = blob(LARGER_THAN_ONE_PART);
    let (_, other_content) = blob(LARGER_THAN_ONE_PART);
    let refused = store.put(&digest, other_content.as_slice()).await;
    assert!(matches!(refused, Err(BlobStoreError::DigestMismatch(_))));
    assert!(!store.exists(&digest).await.unwrap());
}

pub async fn stores_a_blob_larger_than_one_part(store: &impl BlobStore) {
    let (digest, content) = blob(LARGER_THAN_ONE_PART);
    store.put(&digest, content.as_slice()).await.unwrap();
    assert_eq!(read_back(store, &digest).await, Some(content));
}

pub async fn stores_an_identical_blob_once(store: &impl BlobStore) {
    let (digest, content) = blob(1024);
    store.put(&digest, content.as_slice()).await.unwrap();
    let second = store.put(&digest, content.as_slice()).await.unwrap();
    assert_eq!(second, Stored::AlreadyPresent);
}

pub async fn refuses_mismatched_bytes_for_a_digest_already_stored(store: &impl BlobStore) {
    let (digest, content) = blob(1024);
    let (_, other_content) = blob(1024);
    store.put(&digest, content.as_slice()).await.unwrap();
    let refused = store.put(&digest, other_content.as_slice()).await;
    assert!(matches!(refused, Err(BlobStoreError::DigestMismatch(_))));
    assert_eq!(read_back(store, &digest).await, Some(content));
}

pub async fn answers_nothing_for_a_blob_it_does_not_hold(store: &impl BlobStore) {
    let (digest, _) = blob(1024);
    assert!(!store.exists(&digest).await.unwrap());
    assert!(read_back(store, &digest).await.is_none());
}

pub async fn deletes_a_blob(store: &impl BlobStore) {
    let (digest, content) = blob(1024);
    store.put(&digest, content.as_slice()).await.unwrap();
    store.delete(&digest).await.unwrap();
    assert!(!store.exists(&digest).await.unwrap());
}

pub async fn deleting_a_blob_it_does_not_hold_succeeds(store: &impl BlobStore) {
    let (digest, _) = blob(1024);
    assert!(store.delete(&digest).await.is_ok());
}

/// One test per behaviour of the specification, for the store `$open` returns with its guard.
#[macro_export]
macro_rules! durable_store_specification {
    ($open:expr) => {
        $crate::durable_store_specification!(@tests $open;
            stores_a_blob_and_serves_its_bytes,
            tells_the_size_of_a_blob_it_serves,
            refuses_a_blob_whose_bytes_do_not_match_its_digest,
            refuses_a_large_blob_whose_bytes_do_not_match_its_digest,
            stores_a_blob_larger_than_one_part,
            stores_an_identical_blob_once,
            refuses_mismatched_bytes_for_a_digest_already_stored,
            answers_nothing_for_a_blob_it_does_not_hold,
            deletes_a_blob,
            deleting_a_blob_it_does_not_hold_succeeds,
        );
    };
    (@tests $open:expr; $($behaviour:ident),* $(,)?) => {
        $(
            #[tokio::test]
            async fn $behaviour() {
                let (store, _guard) = $open.await;
                support::$behaviour(&store).await;
            }
        )*
    };
}
