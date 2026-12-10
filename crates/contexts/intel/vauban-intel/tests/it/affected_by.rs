//! What an advisory affects across every held artefact: an artefact whose composition is not
//! determined is undetermined, never unaffected.

use vauban_composition::contract::{DeterminedCompositions, ReadModelError};
use vauban_intel::application::port::{AdvisoryReference, AdvisoryResolution, AffectedArtefacts};
use vauban_intel::application::{AffectedAnswer, AffectedBy};
use vauban_intel::contract::FindingsUnavailable;
use vauban_registry::contract::{HeldArtefacts, HeldArtefactsUnavailable};

const CVE: &str = "CVE-2026-1234";

fn ghsa() -> AdvisoryReference {
    AdvisoryReference {
        feed: "GHSA".to_owned(),
        id: "GHSA-7fh5-64p2-3v2j".to_owned(),
    }
}

/// The id names the GHSA record that aliases it, or nothing.
struct Known(bool);

impl AdvisoryResolution for Known {
    async fn resolve(&self, _: &str) -> Result<Vec<AdvisoryReference>, FindingsUnavailable> {
        Ok(if self.0 { vec![ghsa()] } else { Vec::new() })
    }
}

struct Affected(u64);

impl AffectedArtefacts for Affected {
    async fn affected(&self, _: &[AdvisoryReference]) -> Result<u64, FindingsUnavailable> {
        Ok(self.0)
    }
}

struct Determined(u64);

impl DeterminedCompositions for Determined {
    async fn determined(&self) -> Result<u64, ReadModelError> {
        Ok(self.0)
    }
}

struct Held(u64);

impl HeldArtefacts for Held {
    async fn held_artefacts(&self) -> Result<u64, HeldArtefactsUnavailable> {
        Ok(self.0)
    }
}

async fn answer(held: u64, determined: u64, affected: u64) -> Option<AffectedAnswer> {
    AffectedBy::new(
        Known(true),
        Affected(affected),
        Determined(determined),
        Held(held),
    )
    .answer(CVE)
    .await
    .expect("every count is readable")
}

#[tokio::test]
async fn never_counts_an_artefact_of_unknown_composition_as_unaffected() {
    let answer = answer(3, 2, 1).await.expect("the advisory is known");

    assert_eq!(
        (answer.affected, answer.undetermined, answer.unaffected),
        (1, 1, 1)
    );
}

#[tokio::test]
async fn counts_artefacts_still_being_analysed_as_undetermined() {
    let answer = answer(5, 2, 0).await.expect("the advisory is known");

    assert_eq!((answer.undetermined, answer.unaffected), (3, 2));
}

#[tokio::test]
async fn names_the_records_the_id_resolves_to() {
    let answer = answer(1, 1, 1).await.expect("the advisory is known");

    assert_eq!(answer.advisories, vec![ghsa()]);
}

#[tokio::test]
async fn answers_nothing_for_an_id_no_feed_knows() {
    let answer = AffectedBy::new(Known(false), Affected(0), Determined(0), Held(0))
        .answer(CVE)
        .await
        .expect("every count is readable");

    assert_eq!(answer, None);
}
