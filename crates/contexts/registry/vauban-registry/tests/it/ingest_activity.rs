//! How many artefacts the install took in since a moment: read by another context through the
//! registry's contract.

use crate::oci::Registry;

use time::{Duration, OffsetDateTime};
use vauban_registry::contract::IngestActivity;

#[tokio::test]
async fn an_artefact_pushed_after_the_moment_is_counted() {
    let name = format!("ingest/{}", uuid::Uuid::now_v7().simple());
    let registry = Registry::declaring_all(&[name]).await;
    let since = OffsetDateTime::now_utc() - Duration::minutes(1);
    let before = registry
        .holdings()
        .artefacts_ingested_since(since)
        .await
        .unwrap();

    registry.pushed_manifest("1.0").await;

    let after = registry
        .holdings()
        .artefacts_ingested_since(since)
        .await
        .unwrap();
    assert!(after > before, "{after} after, {before} before");
}

#[tokio::test]
async fn nothing_is_counted_from_a_moment_still_to_come() {
    let name = format!("ingest/{}", uuid::Uuid::now_v7().simple());
    let registry = Registry::declaring_all(&[name]).await;
    registry.pushed_manifest("1.0").await;

    let later = OffsetDateTime::now_utc() + Duration::days(1);

    assert_eq!(
        registry
            .holdings()
            .artefacts_ingested_since(later)
            .await
            .unwrap(),
        0
    );
}
