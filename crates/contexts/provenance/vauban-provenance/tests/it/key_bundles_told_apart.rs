//! `vauban maintain` reads again the bundles kept before one made with a key was told apart. A
//! bundle the store cannot serve leaves the pass for the next run; one served, and not made with a
//! key, stays as it was refused while the pass goes on; the bundles after either are read all the
//! same.

use std::sync::Mutex;

use time::macros::datetime;
use vauban_provenance::application::port::{
    AttestationError, BundlesKeptBefore, CheckedAgainError, KeptDocuments, KeyBundleReading,
    KeySigned, RecordsError, RefusedSignature, SignatureCheck, SignatureChecks, TagSignature,
};
use vauban_provenance::application::{KeyBundlesToldApart, tell_apart_key_bundles};
use vauban_provenance::contract::KeyCheckedUpTo;
use vauban_provenance::domain::{Assurance, SignatureRefusal};
use vauban_storage::contract::Digest;

const MADE_WITH_A_KEY: &[u8] = b"a bundle made with a key";
const LOGGED_NOWHERE: &[u8] = b"a bundle no log holds";
const BATCH: usize = 10;

fn digest(byte: u8) -> Digest {
    format!("sha256:{}", format!("{byte:02x}").repeat(32))
        .parse()
        .expect("a digest")
}

/// A signature refused before keys were told apart, whose bundle is `document`.
fn refused(document: u8) -> RefusedSignature {
    RefusedSignature {
        subject: digest(1),
        signature: digest(document + 100),
        document: digest(document),
        assurance: Assurance::InclusionProof,
    }
}

/// What the bundles kept before are, as the test says, and what the pass keeps of them.
#[derive(Default)]
struct KeptBefore {
    refused: Vec<RefusedSignature>,
    reading: Mutex<Option<KeyBundleReading>>,
    told_apart: Mutex<Vec<Digest>>,
    /// The run is cut short once it has asked for this many pages.
    pages_before_a_cut: Mutex<Option<usize>>,
}

impl BundlesKeptBefore for KeptBefore {
    async fn key_bundle_reading(&self) -> Result<Option<KeyBundleReading>, RecordsError> {
        Ok(self.reading.lock().expect("unpoisoned").clone())
    }

    async fn keep_key_bundle_reading(
        &self,
        reading: &KeyBundleReading,
    ) -> Result<(), RecordsError> {
        *self.reading.lock().expect("unpoisoned") = Some(reading.clone());
        Ok(())
    }

    async fn refused_before(
        &self,
        after: Option<&KeyCheckedUpTo>,
        limit: usize,
    ) -> Result<Vec<RefusedSignature>, RecordsError> {
        if let Some(pages) = self.pages_before_a_cut.lock().expect("unpoisoned").as_mut() {
            if *pages == 0 {
                return Err(RecordsError("the run is cut short".into()));
            }
            *pages -= 1;
        }
        Ok(self
            .refused
            .iter()
            .filter(|refused| {
                after.is_none_or(|after| refused.signature.to_string() > after.signature)
            })
            .take(limit)
            .cloned()
            .collect())
    }

    async fn tell_apart_as_made_with_a_key(
        &self,
        refused: &RefusedSignature,
    ) -> Result<bool, RecordsError> {
        self.told_apart
            .lock()
            .expect("unpoisoned")
            .push(refused.document.clone());
        Ok(true)
    }
}

/// The store: each bundle as the test says, served, gone, or out of reach for now.
struct Store(Mutex<Vec<(Digest, Served)>>);

#[derive(Clone)]
enum Served {
    As(&'static [u8]),
    Gone,
    OutOfReach,
}

impl Store {
    fn holding(bundles: &[(u8, Served)]) -> Self {
        Self(Mutex::new(
            bundles
                .iter()
                .map(|(document, served)| (digest(*document), served.clone()))
                .collect(),
        ))
    }

    fn now_serving(&self, document: u8, bundle: &'static [u8]) {
        for (held, served) in self.0.lock().expect("unpoisoned").iter_mut() {
            if *held == digest(document) {
                *served = Served::As(bundle);
            }
        }
    }
}

impl KeptDocuments for Store {
    async fn bundle(&self, document: &Digest) -> Result<Vec<u8>, AttestationError> {
        let served = self
            .0
            .lock()
            .expect("unpoisoned")
            .iter()
            .find(|(held, _)| held == document)
            .map(|(_, served)| served.clone());
        match served {
            Some(Served::As(bundle)) => Ok(bundle.to_vec()),
            Some(Served::Gone) | None => Err(AttestationError::Missing(document.clone())),
            Some(Served::OutOfReach) => Err(AttestationError::StoreUnavailable(
                "the store does not answer".into(),
            )),
        }
    }

    async fn signature_under_tag(
        &self,
        _: &Digest,
        _: &Digest,
        _: &Digest,
    ) -> Result<Option<TagSignature>, AttestationError> {
        unreachable!("no signature is read under a tag here")
    }
}

/// A bundle made with a key is refused as such; any other, as no log holds it.
struct Checks;

impl SignatureChecks for Checks {
    fn trusted_root(&self) -> &str {
        "root"
    }

    async fn checked(&self, bundle: &[u8], _: &Digest) -> Option<SignatureCheck> {
        let refusal = if bundle == MADE_WITH_A_KEY {
            SignatureRefusal::SignedWithAKey
        } else {
            SignatureRefusal::NotInTheLog
        };
        Some(SignatureCheck {
            trusted_root: "root".to_owned(),
            assurance: Assurance::InclusionProof,
            outcome: Err(refusal),
        })
    }

    async fn checked_attestation(&self, _: &[u8], _: &Digest) -> SignatureCheck {
        unreachable!("no provenance is attached here")
    }

    async fn checked_under_tag(&self, _: &TagSignature) -> SignatureCheck {
        unreachable!("no signature is read under a tag here")
    }

    fn is_signed_with(&self, _: &KeySigned<'_>, _: &str) -> bool {
        unreachable!("no key is checked here")
    }
}

async fn tell_apart(kept: &KeptBefore, store: &Store) -> KeyBundlesToldApart {
    tell_apart_in_pages_of(BATCH, kept, store)
        .await
        .expect("the pass runs")
}

async fn tell_apart_in_pages_of(
    batch: usize,
    kept: &KeptBefore,
    store: &Store,
) -> Result<KeyBundlesToldApart, CheckedAgainError> {
    tell_apart_key_bundles(kept, store, &Checks, batch, datetime!(2026-12-23 09:00 UTC)).await
}

fn is_done(kept: &KeptBefore) -> bool {
    kept.reading
        .lock()
        .expect("unpoisoned")
        .as_ref()
        .is_some_and(|reading| reading.is_done)
}

fn told_apart(kept: &KeptBefore) -> Vec<Digest> {
    kept.told_apart.lock().expect("unpoisoned").clone()
}

fn kept_before(documents: &[u8]) -> KeptBefore {
    KeptBefore {
        refused: documents.iter().copied().map(refused).collect(),
        ..KeptBefore::default()
    }
}

/// Three bundles made with a key, the one in the middle out of reach for now.
fn the_middle_one_out_of_reach() -> Store {
    Store::holding(&[
        (1, Served::As(MADE_WITH_A_KEY)),
        (2, Served::OutOfReach),
        (3, Served::As(MADE_WITH_A_KEY)),
    ])
}

#[tokio::test]
async fn a_pass_whose_store_cannot_serve_a_bundle_is_not_done_and_counts_it_as_left() {
    let kept = kept_before(&[1, 2, 3]);

    let run = tell_apart(&kept, &the_middle_one_out_of_reach()).await;

    assert_eq!((run.left, is_done(&kept)), (1, false));
}

#[tokio::test]
async fn the_bundles_after_one_the_store_cannot_serve_are_told_apart_in_the_same_run() {
    let kept = kept_before(&[1, 2, 3]);

    tell_apart(&kept, &the_middle_one_out_of_reach()).await;

    assert_eq!(told_apart(&kept), vec![digest(1), digest(3)]);
}

#[tokio::test]
async fn a_store_out_of_reach_for_two_runs_has_the_third_tell_its_bundle_apart() {
    let kept = kept_before(&[1, 2, 3]);
    let store = the_middle_one_out_of_reach();
    tell_apart(&kept, &store).await;
    tell_apart(&kept, &store).await;
    store.now_serving(2, MADE_WITH_A_KEY);

    let run = tell_apart(&kept, &store).await;

    assert_eq!(
        (
            told_apart(&kept).contains(&digest(2)),
            run.left,
            is_done(&kept)
        ),
        (true, 0, true)
    );
}

#[tokio::test]
async fn a_bundle_served_and_not_made_with_a_key_stays_refused_while_the_pass_goes_on() {
    let kept = kept_before(&[1, 2]);
    let store = Store::holding(&[
        (1, Served::As(LOGGED_NOWHERE)),
        (2, Served::As(MADE_WITH_A_KEY)),
    ]);

    tell_apart(&kept, &store).await;

    assert_eq!((told_apart(&kept), is_done(&kept)), (vec![digest(2)], true));
}

#[tokio::test]
async fn a_bundle_gone_from_the_store_is_passed_over() {
    let kept = kept_before(&[1, 2]);
    let store = Store::holding(&[(1, Served::Gone), (2, Served::As(MADE_WITH_A_KEY))]);

    tell_apart(&kept, &store).await;

    assert_eq!((told_apart(&kept), is_done(&kept)), (vec![digest(2)], true));
}

#[tokio::test]
async fn a_run_cut_short_after_leaving_a_bundle_has_the_next_run_tell_it_apart() {
    let kept = kept_before(&[1, 2, 3]);
    let store = the_middle_one_out_of_reach();
    *kept.pages_before_a_cut.lock().expect("unpoisoned") = Some(2);
    let _cut_short = tell_apart_in_pages_of(1, &kept, &store).await;
    *kept.pages_before_a_cut.lock().expect("unpoisoned") = None;
    store.now_serving(2, MADE_WITH_A_KEY);

    tell_apart_in_pages_of(1, &kept, &store)
        .await
        .expect("the pass runs");

    assert_eq!(
        (told_apart(&kept).contains(&digest(2)), is_done(&kept)),
        (true, true)
    );
}
