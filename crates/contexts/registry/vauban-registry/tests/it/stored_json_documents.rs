//! A document is read back only as far as its reader accepts, whatever size the store records.

use std::sync::Arc;

use tokio::io::AsyncRead;
use vauban_registry::application::port::JsonDocuments;
use vauban_registry::infrastructure::StoredJsonDocuments;
use vauban_storage::contract::{Blob, BlobStore, BlobStoreError, Digest, Stored};

const CONTENT: &[u8] = b"{\"a\":1}";

/// A store that holds [`CONTENT`] under every digest, and records it as of this size.
struct Recording(u64);

impl BlobStore for Recording {
    async fn put(
        &self,
        _: &Digest,
        _: impl AsyncRead + Unpin + Send,
    ) -> Result<Stored, BlobStoreError> {
        Ok(Stored::AlreadyPresent)
    }

    async fn get(&self, _: &Digest) -> Result<Option<Blob>, BlobStoreError> {
        Ok(Some(Blob {
            size: self.0,
            content: Box::pin(CONTENT),
        }))
    }

    async fn exists(&self, _: &Digest) -> Result<bool, BlobStoreError> {
        Ok(true)
    }

    async fn delete(&self, _: &Digest) -> Result<(), BlobStoreError> {
        Ok(())
    }
}

async fn read(recorded: u64, at_most: usize) -> Option<Vec<u8>> {
    let digest = format!("sha256:{}", "ab".repeat(32));
    StoredJsonDocuments(Arc::new(Recording(recorded)))
        .read(&digest.parse().expect("a digest"), at_most)
        .await
        .expect("the store answers")
}

#[tokio::test]
async fn reads_a_document_as_long_as_its_reader_accepts() {
    let read = read(CONTENT.len() as u64, CONTENT.len()).await;

    assert_eq!(read.as_deref(), Some(CONTENT));
}

#[tokio::test]
async fn refuses_a_document_longer_than_its_reader_accepts_even_when_recorded_as_shorter() {
    assert_eq!(read(1, CONTENT.len() - 1).await, None);
}
