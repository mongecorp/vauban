//! Runs against the S3-compatible store `just up` starts (Garage); override with VAUBAN_TEST_S3_*.

mod support;
mod upload_support;

use vauban_storage::contract::BlobStore;
use vauban_storage::infrastructure::s3::{S3BlobStore, S3Settings};

fn setting(name: &str, development_default: &str) -> String {
    std::env::var(format!("VAUBAN_TEST_S3_{name}"))
        .unwrap_or_else(|_| development_default.to_owned())
}

fn settings() -> S3Settings {
    S3Settings {
        endpoint: setting("ENDPOINT", "http://localhost:9000"),
        region: setting("REGION", "garage"),
        bucket: setting("BUCKET", "vauban"),
        access_key_id: setting("ACCESS_KEY_ID", "GK00000000000000000000000a"),
        secret_access_key: setting(
            "SECRET_ACCESS_KEY",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
    }
}

async fn open() -> (S3BlobStore, ()) {
    (S3BlobStore::connect(settings()), ())
}

durable_store_specification!(open());
blob_uploads_specification!(open());

#[tokio::test]
async fn a_stored_blob_is_read_back_by_a_store_connected_afterwards() {
    let (digest, content) = support::blob(1024);
    S3BlobStore::connect(settings())
        .put(&digest, content.as_slice())
        .await
        .unwrap();
    let reconnected = S3BlobStore::connect(settings());
    assert_eq!(
        support::read_back(&reconnected, &digest).await,
        Some(content)
    );
}

#[test]
fn settings_never_show_the_secret_access_key() {
    let shown = format!("{:?}", settings());
    assert!(!shown.contains(&settings().secret_access_key));
}
