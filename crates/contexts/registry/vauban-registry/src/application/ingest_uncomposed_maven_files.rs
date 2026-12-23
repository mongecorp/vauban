use time::{Duration, OffsetDateTime};
use vauban_composition_contract::{ReadModelError, RecordedCompositions};

use super::port::{MavenFiles, MavenFilesError};

/// How many held main archives are read, and asked about, at a time.
const PAGE: u64 = 500;

/// How long a main archive is left to the ingestion its deploy enqueued before it is ingested
/// again.
const NORMAL_PATH: Duration = Duration::hours(1);

#[derive(Debug, thiserror::Error)]
pub enum MavenBackfillError {
    #[error(transparent)]
    Files(#[from] MavenFilesError),
    #[error(transparent)]
    Compositions(#[from] ReadModelError),
}

/// Ingests again, oldest first and at most `limit` of them, the main archives held longer than the
/// normal path takes that have no composition recorded and were never ingested again; answers how
/// many.
pub async fn ingest_uncomposed_maven_files(
    files: &impl MavenFiles,
    compositions: &impl RecordedCompositions,
    limit: usize,
) -> Result<usize, MavenBackfillError> {
    let deployed_before = OffsetDateTime::now_utc() - NORMAL_PATH;
    let mut uncomposed = Vec::new();
    let mut skipped = 0;
    while uncomposed.len() < limit {
        let page = files
            .main_archives_never_ingested_again(deployed_before, skipped, PAGE)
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
        files.ingest_again(ingested).await?;
    }
    Ok(uncomposed.len())
}
