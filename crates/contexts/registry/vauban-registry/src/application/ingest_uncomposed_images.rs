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

/// Examines, oldest first, the image manifests held longer than the normal path takes and never
/// examined: each found composed is noted, and at most `limit` found uncomposed are ingested again;
/// answers how many.
pub async fn ingest_uncomposed_images(
    manifests: &impl UncomposedManifests,
    compositions: &impl RecordedCompositions,
    limit: usize,
) -> Result<usize, ImageBackfillError> {
    let pushed_before = OffsetDateTime::now_utc() - NORMAL_PATH;
    let mut ingested = 0;
    while ingested < limit {
        let page = manifests.images_never_examined(pushed_before, PAGE).await?;
        if page.is_empty() {
            break;
        }
        let digests: Vec<String> = page
            .iter()
            .map(|ingested| ingested.digest.clone())
            .collect();
        let recorded = compositions.recorded_among(&digests).await?;
        let (composed, uncomposed): (Vec<_>, Vec<_>) = page
            .into_iter()
            .zip(recorded)
            .partition(|(_, is_recorded)| *is_recorded);
        let composed: Vec<_> = composed.into_iter().map(|(ingested, _)| ingested).collect();
        manifests.examined(&composed).await?;
        for (uncomposed, _) in uncomposed.into_iter().take(limit - ingested) {
            manifests.ingest_again(&uncomposed).await?;
            ingested += 1;
        }
    }
    Ok(ingested)
}
