//! What was attached to images before Vauban read it on its push is read a batch of held manifests
//! at a time, going on from where a run stopped; once, then once more a day after the first pass
//! began, for what an older `work` passed over meanwhile.

use std::sync::Mutex;

use time::OffsetDateTime;
use time::macros::datetime;
use uuid::Uuid;
use vauban_provenance::application::port::{
    AttachedReading, AttachedReadings, AttestationError, Pass, ProvenanceFailure, RecordProvenance,
    RecordsError,
};
use vauban_provenance::application::read_attached_before;
use vauban_registry::contract::{
    ArtefactIngested, AttachedManifest, AttachedManifests, AttachedPage, ManifestCursor,
    PlacementsError,
};

const IMAGE_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const BEGAN: OffsetDateTime = datetime!(2026-12-22 03:00 UTC);

fn cursor(n: u128) -> ManifestCursor {
    ManifestCursor {
        repository: Uuid::from_u128(1),
        artefact: Uuid::from_u128(n),
    }
}

fn digest_of(n: u128) -> String {
    format!("sha256:{n:064x}")
}

/// `count` held manifests, the odd ones attached to an image; records each page asked for.
struct Held {
    count: u128,
    pages: Mutex<Vec<usize>>,
}

impl Held {
    fn of(count: u128) -> Self {
        Self {
            count,
            pages: Mutex::default(),
        }
    }

    fn pages(&self) -> Vec<usize> {
        self.pages.lock().expect("an unpoisoned lock").clone()
    }
}

impl AttachedManifests for Held {
    async fn attached_among(
        &self,
        after: Option<&ManifestCursor>,
        limit: usize,
    ) -> Result<AttachedPage, PlacementsError> {
        let first = after.map_or(1, |after| after.artefact.as_u128() + 1);
        let looked_at: Vec<u128> = (first..=self.count).take(limit).collect();
        self.pages
            .lock()
            .expect("an unpoisoned lock")
            .push(looked_at.len());
        let attached = looked_at
            .iter()
            .filter(|n| *n % 2 == 1)
            .map(|n| AttachedManifest {
                repository: "library/app".to_owned(),
                digest: digest_of(*n).parse().expect("a digest"),
                media_type: IMAGE_MANIFEST.to_owned(),
            })
            .collect();
        Ok(AttachedPage {
            attached,
            looked_up_to: looked_at.last().map(|n| cursor(*n)),
        })
    }
}

/// Records which manifests it was given; one whose digest ends in `f` is gone from the store.
#[derive(Default)]
struct Recording(Mutex<Vec<String>>);

impl Recording {
    fn recorded(&self) -> Vec<String> {
        self.0.lock().expect("an unpoisoned lock").clone()
    }
}

impl RecordProvenance for Recording {
    async fn record(&self, ingested: &ArtefactIngested) -> Result<(), ProvenanceFailure> {
        self.0
            .lock()
            .expect("an unpoisoned lock")
            .push(ingested.digest.clone());
        if ingested.digest.ends_with('f') {
            let digest = ingested.digest.parse().expect("a digest");
            return Err(AttestationError::Missing(digest).into());
        }
        Ok(())
    }
}

/// The reading kept between runs.
struct Kept(Mutex<Option<AttachedReading>>);

impl Kept {
    fn from(reading: Option<AttachedReading>) -> Self {
        Self(Mutex::new(reading))
    }

    fn now(&self) -> Option<AttachedReading> {
        *self.0.lock().expect("an unpoisoned lock")
    }
}

impl AttachedReadings for Kept {
    async fn reading(&self) -> Result<Option<AttachedReading>, RecordsError> {
        Ok(self.now())
    }

    async fn keep(&self, reading: &AttachedReading) -> Result<(), RecordsError> {
        *self.0.lock().expect("an unpoisoned lock") = Some(*reading);
        Ok(())
    }
}

fn first_pass(after: Option<u128>, is_done: bool) -> Option<AttachedReading> {
    Some(AttachedReading {
        began_at: BEGAN,
        pass: Pass::First,
        after: after.map(cursor),
        is_done,
    })
}

async fn read_at(held: &Held, kept: &Kept, recording: &Recording, now: OffsetDateTime) -> u64 {
    read_attached_before(held, recording, kept, 2, now)
        .await
        .expect("the reading runs")
}

#[tokio::test]
async fn looks_at_every_held_manifest_a_batch_at_a_time_and_reads_those_attached() {
    let (held, kept, recording) = (Held::of(5), Kept::from(None), Recording::default());

    read_at(&held, &kept, &recording, BEGAN).await;

    assert_eq!(
        (held.pages(), recording.recorded(), kept.now()),
        (
            vec![2, 2, 1, 0],
            vec![digest_of(1), digest_of(3), digest_of(5)],
            first_pass(Some(5), true)
        )
    );
}

#[tokio::test]
async fn goes_on_from_the_last_manifest_looked_at_when_the_last_run_stopped() {
    let (held, kept, recording) = (
        Held::of(5),
        Kept::from(first_pass(Some(3), false)),
        Recording::default(),
    );

    read_at(&held, &kept, &recording, BEGAN).await;

    assert_eq!(recording.recorded(), [digest_of(5)]);
}

#[tokio::test]
async fn reads_nothing_again_within_a_day_of_the_first_pass() {
    let (held, kept, recording) = (
        Held::of(5),
        Kept::from(first_pass(Some(5), true)),
        Recording::default(),
    );

    read_at(&held, &kept, &recording, BEGAN + time::Duration::hours(23)).await;

    assert_eq!(held.pages(), Vec::<usize>::new());
}

#[tokio::test]
async fn reads_everything_once_more_a_day_after_the_first_pass_began() {
    let (held, kept, recording) = (
        Held::of(5),
        Kept::from(first_pass(Some(5), true)),
        Recording::default(),
    );

    read_at(&held, &kept, &recording, BEGAN + time::Duration::hours(25)).await;

    assert_eq!(
        (
            recording.recorded().len(),
            kept.now().map(|reading| reading.pass)
        ),
        (3, Some(Pass::Second))
    );
}

#[tokio::test]
async fn reads_nothing_after_the_second_pass() {
    let second = AttachedReading {
        pass: Pass::Second,
        ..first_pass(Some(5), true).expect("a reading")
    };
    let (held, kept, recording) = (Held::of(5), Kept::from(Some(second)), Recording::default());

    read_at(&held, &kept, &recording, BEGAN + time::Duration::days(30)).await;

    assert_eq!(held.pages(), Vec::<usize>::new());
}

#[tokio::test]
async fn passes_over_a_manifest_that_can_never_be_read() {
    let (held, kept, recording) = (Held::of(16), Kept::from(None), Recording::default());

    let read = read_at(&held, &kept, &recording, BEGAN).await;

    assert_eq!((read, kept.now()), (8, first_pass(Some(16), true)));
}

/// Records every manifest but one, whose document the store cannot serve for now.
struct StoreDownFor(String);

impl RecordProvenance for StoreDownFor {
    async fn record(&self, ingested: &ArtefactIngested) -> Result<(), ProvenanceFailure> {
        if ingested.digest == self.0 {
            let down = std::io::Error::other("the store is unavailable");
            return Err(AttestationError::StoreUnavailable(Box::new(down)).into());
        }
        Ok(())
    }
}

#[tokio::test]
async fn stops_where_the_store_is_unavailable_and_keeps_the_last_batch_read_whole() {
    let (held, kept) = (Held::of(5), Kept::from(None));

    let read = read_attached_before(&held, &StoreDownFor(digest_of(3)), &kept, 2, BEGAN).await;

    assert_eq!(
        (read.is_err(), kept.now()),
        (true, first_pass(Some(2), false))
    );
}
