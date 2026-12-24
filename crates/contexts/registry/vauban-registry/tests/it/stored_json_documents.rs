//! A document is read back only as far as its reader accepts, and not at all when stored as longer.

use std::io::Cursor;
use std::sync::Arc;

use tokio::io::AsyncRead;
use vauban_registry::application::port::{DeclaredType, JsonDocuments, ReadThrough};
use vauban_registry::infrastructure::StoredJsonDocuments;
use vauban_storage::contract::{Blob, BlobStore, BlobStoreError, Digest, Stored};

const CONTENT: &[u8] = b"{\"a\":1}";

/// A store that holds one content under every digest, and records it as of some size.
struct Holding {
    content: Vec<u8>,
    recorded: u64,
}

impl BlobStore for Holding {
    async fn put(
        &self,
        _: &Digest,
        _: impl AsyncRead + Unpin + Send,
    ) -> Result<Stored, BlobStoreError> {
        Ok(Stored::AlreadyPresent)
    }

    async fn get(&self, _: &Digest) -> Result<Option<Blob>, BlobStoreError> {
        Ok(Some(Blob {
            size: self.recorded,
            content: Box::pin(Cursor::new(self.content.clone())),
        }))
    }

    async fn exists(&self, _: &Digest) -> Result<bool, BlobStoreError> {
        Ok(true)
    }

    async fn delete(&self, _: &Digest) -> Result<(), BlobStoreError> {
        Ok(())
    }
}

fn holding(content: impl Into<Vec<u8>>, recorded: u64) -> StoredJsonDocuments<Holding> {
    let content = content.into();
    StoredJsonDocuments(Arc::new(Holding { content, recorded }))
}

fn digest() -> Digest {
    format!("sha256:{}", "ab".repeat(32))
        .parse()
        .expect("a digest")
}

async fn read(recorded: u64, at_most: usize) -> Option<Vec<u8>> {
    let documents = holding(CONTENT, recorded);
    let read = documents.read(&digest(), at_most).await;
    read.expect("the store answers")
}

async fn read_through(content: impl Into<Vec<u8>>, at_most: u64) -> ReadThrough {
    let documents = holding(content, 1);
    let read = documents.declared_type(&digest(), at_most).await;
    read.expect("the store answers")
}

async fn declared_type(content: impl Into<Vec<u8>>, at_most: u64) -> DeclaredType {
    read_through(content, at_most).await.declared
}

const AMPLE: u64 = 64 * 1024 * 1024;

#[tokio::test]
async fn reads_a_document_as_long_as_its_reader_accepts() {
    let read = read(CONTENT.len() as u64, CONTENT.len()).await;

    assert_eq!(read.as_deref(), Some(CONTENT));
}

#[tokio::test]
async fn refuses_a_document_longer_than_its_reader_accepts_even_when_recorded_as_shorter() {
    assert_eq!(read(1, CONTENT.len() - 1).await, None);
}

#[tokio::test]
async fn tells_the_type_an_object_declares_wherever_it_does() {
    let content =
        r#" {"subject":[{"_type":"another"}],"predicate":{"a":[1,null]},"_type":"mine"} "#;

    assert_eq!(
        declared_type(content, AMPLE).await,
        DeclaredType::Of("mine".to_owned())
    );
}

#[tokio::test]
async fn tells_no_type_of_what_is_not_one_object_declaring_one() {
    for content in [
        r#"["mine"]"#,
        r#"{"type":"mine"}"#,
        r#"{"_type":1}"#,
        r#"{"_type":"mine","_type":"another"}"#,
        r#"{"_type":"mine"}{}"#,
        r#"{"_type":"mine""#,
        "{\"_type\":\"mine\",\"a\":\"\0\"}",
        "",
    ] {
        assert_eq!(
            declared_type(content, AMPLE).await,
            DeclaredType::None,
            "{content:?}"
        );
    }
}

#[tokio::test]
async fn finds_too_large_an_object_longer_than_its_reader_accepts() {
    let content = r#"{"_type":"mine","a":[1,2,3]}"#;

    assert_eq!(
        (
            declared_type(content, content.len() as u64).await,
            declared_type(content, content.len() as u64 - 1).await
        ),
        (DeclaredType::Of("mine".to_owned()), DeclaredType::TooLarge)
    );
}

#[tokio::test]
async fn finds_too_large_on_its_stored_size_what_its_reader_does_not_accept() {
    let content = r#"{"_type":"mine","a":[1,2,3]}"#;
    let documents = holding(content, AMPLE + 1);

    let read = documents.declared_type(&digest(), AMPLE).await;

    assert_eq!(
        read.expect("the store answers"),
        ReadThrough {
            declared: DeclaredType::TooLarge,
            length: 0
        }
    );
}

#[tokio::test]
async fn tells_how_much_of_a_document_it_read() {
    let content = r#"{"_type":"mine","a":[1,2,3]}"#;

    let read = read_through(content, AMPLE).await;

    assert_eq!(read.length, content.len() as u64);
}

#[tokio::test]
async fn reads_past_a_long_string_inside_what_the_object_holds() {
    let string = "x".repeat(17 * 1024 * 1024);
    let content = format!(r#"{{"_type":"mine","a":["{string}",{{"{string}":1}}]}}"#);

    assert_eq!(
        declared_type(content, AMPLE).await,
        DeclaredType::Of("mine".to_owned())
    );
}

#[tokio::test]
async fn tells_no_type_of_what_would_have_to_be_held_to_be_read() {
    let long = "x".repeat(65 * 1024);
    let escaped = r"\n".repeat(65 * 1024);

    for (which, content) in [
        ("a long key", format!(r#"{{"_type":"mine","{long}":1}}"#)),
        (
            "a long key, all of it escaped",
            format!(r#"{{"_type":"mine","{escaped}":1}}"#),
        ),
        ("a long type", format!(r#"{{"_type":"{long}"}}"#)),
        ("one long string", format!(r#""{long}""#)),
        (
            "a deep list",
            format!(
                r#"{{"_type":"mine","a":{}{}}}"#,
                "[".repeat(2_000),
                "]".repeat(2_000)
            ),
        ),
    ] {
        assert_eq!(
            declared_type(content, AMPLE).await,
            DeclaredType::None,
            "{which}"
        );
    }
}
