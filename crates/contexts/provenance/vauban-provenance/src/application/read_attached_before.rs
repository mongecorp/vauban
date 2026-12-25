//! `vauban maintain` reads what was attached to images before Vauban read it on its push: the
//! signatures and attestations held as referrers or under an image's tag.

use time::{Duration, OffsetDateTime};
use vauban_registry::contract::{
    ArtefactIngested, AttachedManifest, AttachedManifests, PlacementsError,
};

use super::port::{
    AttachedReading, AttachedReadings, Pass, ProvenanceFailure, RecordProvenance, RecordsError,
};

/// How long after the first pass began the second begins: an older `work` is gone by then.
pub const SECOND_PASS_AFTER: Duration = Duration::days(1);

#[derive(Debug, thiserror::Error)]
pub enum AttachedReadingError {
    #[error(transparent)]
    Attached(#[from] PlacementsError),
    #[error(transparent)]
    Progress(#[from] RecordsError),
    #[error(transparent)]
    Recording(#[from] ProvenanceFailure),
}

/// Records each manifest attached to an image as its push would have, looking at `batch` held
/// manifests at a time and going on from where the last run stopped; how many it read. A second
/// pass follows the first a day after it began, and none after that. One that can never be read
/// is passed over.
pub async fn read_attached_before(
    attached: &impl AttachedManifests,
    recording: &impl RecordProvenance,
    readings: &impl AttachedReadings,
    batch: usize,
    now: OffsetDateTime,
) -> Result<u64, AttachedReadingError> {
    let Some(mut reading) = reading_to_go_on_with(readings, now).await? else {
        return Ok(0);
    };
    let mut read = 0;
    loop {
        let page = attached
            .attached_among(reading.after.as_ref(), batch)
            .await?;
        let Some(last) = page.looked_up_to else {
            reading.is_done = true;
            readings.keep(&reading).await?;
            return Ok(read);
        };
        for manifest in &page.attached {
            recorded(recording, manifest).await?;
            read += 1;
        }
        reading.after = Some(last);
        readings.keep(&reading).await?;
    }
}

/// The pass under way, a new one when one is due; none when none is.
async fn reading_to_go_on_with(
    readings: &impl AttachedReadings,
    now: OffsetDateTime,
) -> Result<Option<AttachedReading>, RecordsError> {
    Ok(match readings.reading().await? {
        None => Some(AttachedReading {
            began_at: now,
            pass: Pass::First,
            after: None,
            is_done: false,
        }),
        Some(reading) if !reading.is_done => Some(reading),
        Some(reading)
            if reading.pass == Pass::First && now >= reading.began_at + SECOND_PASS_AFTER =>
        {
            Some(AttachedReading {
                pass: Pass::Second,
                after: None,
                is_done: false,
                ..reading
            })
        }
        Some(_) => None,
    })
}

async fn recorded(
    recording: &impl RecordProvenance,
    manifest: &AttachedManifest,
) -> Result<(), ProvenanceFailure> {
    let pushed = ArtefactIngested {
        repository: manifest.repository.clone(),
        digest: manifest.digest.to_string(),
        media_type: manifest.media_type.clone(),
        pushed_by: None,
        is_pulled_through: false,
        held_as: None,
    };
    match recording.record(&pushed).await {
        Err(failure) if failure.is_permanent() => Ok(()),
        outcome => outcome,
    }
}
