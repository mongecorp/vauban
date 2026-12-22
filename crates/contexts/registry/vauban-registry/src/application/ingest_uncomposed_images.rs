use time::{Duration, OffsetDateTime};
use vauban_composition_contract::{ReadModelError, RecordedCompositions};

use super::port::{ManifestsError, UncomposedManifests};

/// How many held image manifests are read, and asked about, at a time.
const PAGE: u64 = 500;

/// How long an image is left to the ingestion its push enqueued before it is ingested again.
const NORMAL_PATH: Duration = Duration::hours(1);

#[derive(Debug, thiserror::Error)]
pub enum ImageBackfillError {
    #[error(transparent)]
    Manifests(#[from] ManifestsError),
    #[error(transparent)]
    Compositions(#[from] ReadModelError),
}

/// Ingests again, oldest first and at most `limit` of them, the image manifests held longer than
/// the normal path takes that have no composition recorded and were never ingested again;
/// answers how many.
pub async fn ingest_uncomposed_images(
    manifests: &impl UncomposedManifests,
    compositions: &impl RecordedCompositions,
    limit: usize,
) -> Result<usize, ImageBackfillError> {
    let pushed_before = OffsetDateTime::now_utc() - NORMAL_PATH;
    let mut uncomposed = Vec::new();
    let mut skipped = 0;
    while uncomposed.len() < limit {
        let page = manifests
            .images_never_ingested_again(pushed_before, skipped, PAGE)
            .await?;
        if page.is_empty() {
            break;
        }
        skipped += page.len() as u64;
        let digests: Vec<String> = page
            .iter()
            .map(|ingested| ingested.digest.clone())
            .collect();
        let recorded = compositions.recorded_among(&digests).await?;
        uncomposed.extend(
            page.into_iter()
                .zip(recorded)
                .filter(|(_, is_recorded)| !is_recorded)
                .map(|(ingested, _)| ingested),
        );
    }
    uncomposed.truncate(limit);
    for ingested in &uncomposed {
        manifests.ingest_again(ingested).await?;
    }
    Ok(uncomposed.len())
}
