use time::{Duration, OffsetDateTime};
use vauban_composition_contract::{ReadModelError, RecordedCompositions};

use super::port::{PackageVersions, PackageVersionsError};

/// How many held tarballs are read, and asked about, at a time.
const PAGE: u64 = 500;

/// How long a version is left to the ingestion its holding enqueued before it is ingested again.
const NORMAL_PATH: Duration = Duration::hours(1);

#[derive(Debug, thiserror::Error)]
pub enum BackfillError {
    #[error(transparent)]
    Versions(#[from] PackageVersionsError),
    #[error(transparent)]
    Compositions(#[from] ReadModelError),
}

/// Ingests again, oldest first and at most `limit` of them, the versions held longer than the
/// normal path takes whose tarball has no composition recorded and was never ingested again;
/// answers how many.
pub async fn ingest_uncomposed_package_versions(
    versions: &impl PackageVersions,
    compositions: &impl RecordedCompositions,
    limit: usize,
) -> Result<usize, BackfillError> {
    let published_before = OffsetDateTime::now_utc() - NORMAL_PATH;
    let mut uncomposed = Vec::new();
    let mut skipped = 0;
    while uncomposed.len() < limit {
        let page = versions
            .tarballs_never_ingested_again(published_before, skipped, PAGE)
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
        versions.ingest_again(ingested).await?;
    }
    Ok(uncomposed.len())
}
