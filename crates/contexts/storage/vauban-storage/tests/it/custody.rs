//! Custody: every durable blob is recorded, unreferenced until a manifest counts it (VADR-007).

use crate::support;
use crate::upload_support;

use sqlx::PgPool;
use tempfile::TempDir;
use vauban_storage::contract::{BlobStore, BlobUploads, Digest, UploadError};
use vauban_storage::infrastructure::custody::Custody;
use vauban_storage::infrastructure::filesystem::FilesystemBlobStore;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

async fn custody() -> (Custody<FilesystemBlobStore>, PgPool, TempDir) {
    let root = TempDir::new().expect("a temporary directory");
    let store = FilesystemBlobStore::open(root.path(), 1)
        .await
        .expect("one replica");
    let pool = pool().await;
    (Custody::new(store, pool.clone()), pool, root)
}

async fn open() -> (Custody<FilesystemBlobStore>, TempDir) {
    let (custody, _, root) = custody().await;
    (custody, root)
}

durable_store_specification!(open());
blob_uploads_specification!(open());

/// The blob's reference count and whether it counts as unreferenced, if it is recorded.
async fn record(pool: &PgPool, digest: &Digest) -> Option<(i64, bool)> {
    sqlx::query_as(
        "SELECT reference_count, unreferenced_since IS NOT NULL FROM blob WHERE digest = $1",
    )
    .bind(digest.to_string())
    .fetch_optional(pool)
    .await
    .expect("the blob table is readable")
}

#[tokio::test]
async fn records_a_finished_upload_as_an_unreferenced_blob() {
    let (custody, pool, _root) = custody().await;
    let (digest, content) = support::blob(1024);
    let upload = custody.start().await.unwrap();
    custody.append(upload, 0, content.as_slice()).await.unwrap();
    custody.finish(upload, &digest).await.unwrap();
    assert_eq!(record(&pool, &digest).await, Some((0, true)));
}

#[tokio::test]
async fn records_a_blob_put_whole() {
    let (custody, pool, _root) = custody().await;
    let (digest, content) = support::blob(1024);
    custody.put(&digest, content.as_slice()).await.unwrap();
    assert_eq!(record(&pool, &digest).await, Some((0, true)));
}

async fn size(pool: &PgPool, digest: &Digest) -> Option<i64> {
    sqlx::query_scalar("SELECT size FROM blob WHERE digest = $1")
        .bind(digest.to_string())
        .fetch_one(pool)
        .await
        .expect("the blob is recorded")
}

#[tokio::test]
async fn records_the_size_of_a_blob_put_whole() {
    let (custody, pool, _root) = custody().await;
    let (digest, content) = support::blob(1536);
    custody.put(&digest, content.as_slice()).await.unwrap();
    assert_eq!(size(&pool, &digest).await, Some(1536));
}

#[tokio::test]
async fn records_the_size_of_a_finished_upload() {
    let (custody, pool, _root) = custody().await;
    let (digest, content) = support::blob(2048);
    let upload = custody.start().await.unwrap();
    custody.append(upload, 0, &content[..1000]).await.unwrap();
    custody
        .append(upload, 1000, &content[1000..])
        .await
        .unwrap();
    custody.finish(upload, &digest).await.unwrap();
    assert_eq!(size(&pool, &digest).await, Some(2048));
}

#[tokio::test]
async fn records_nothing_for_bytes_that_miss_their_digest() {
    let (custody, pool, _root) = custody().await;
    let (digest, _) = support::blob(1024);
    let (_, other) = support::blob(1024);
    assert!(custody.put(&digest, other.as_slice()).await.is_err());
    assert_eq!(record(&pool, &digest).await, None);
}

#[tokio::test]
async fn refuses_an_upload_of_a_blob_being_collected() {
    let (custody, pool, _root) = custody().await;
    let (digest, content) = support::blob(1024);
    sqlx::query("INSERT INTO blob (digest, is_deleting) VALUES ($1, true)")
        .bind(digest.to_string())
        .execute(&pool)
        .await
        .unwrap();
    let upload = custody.start().await.unwrap();
    custody.append(upload, 0, content.as_slice()).await.unwrap();
    assert!(matches!(
        custody.finish(upload, &digest).await,
        Err(UploadError::Store(_))
    ));
}
