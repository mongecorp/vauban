//! What an advisory affects across every held artefact: an artefact whose composition is not
//! determined is undetermined, never unaffected.

use uuid::Uuid;
use vauban_composition::contract::{CompleteCompositions, ReadModelError};
use vauban_identity_contract::{Caller, PrincipalId};
use vauban_intel::application::port::{
    AdvisoryReference, AdvisoryResolution, AffectedAccess, AffectedArtefacts, FeedsAccessError,
    ResolvedAdvisory,
};
use vauban_intel::application::{AffectedAnswer, AffectedBy, AffectedByError, FindAffected};
use vauban_intel::contract::FindingsUnavailable;
use vauban_registry::contract::{HeldArtefacts, HeldArtefactsUnavailable};

const CVE: &str = "CVE-2026-1234";

pub fn ghsa() -> ResolvedAdvisory {
    ResolvedAdvisory {
        advisory: AdvisoryReference {
            feed: "GHSA".to_owned(),
            id: "GHSA-7fh5-64p2-3v2j".to_owned(),
        },
        is_withdrawn: false,
    }
}

fn administrator() -> Caller {
    Caller::unscoped(PrincipalId::from_uuid(Uuid::from_u128(7)))
}

/// Lets ask whoever it is told to.
pub struct Administering(pub bool);

impl AffectedAccess for Administering {
    async fn may_ask(&self, _: &Caller) -> Result<bool, FeedsAccessError> {
        Ok(self.0)
    }
}

/// The id names the GHSA record that aliases it, or nothing.
pub struct Known(pub bool);

impl AdvisoryResolution for Known {
    async fn resolve(&self, _: &str) -> Result<Vec<ResolvedAdvisory>, FindingsUnavailable> {
        Ok(if self.0 { vec![ghsa()] } else { Vec::new() })
    }
}

/// The artefacts the advisory is found in.
pub struct Affected(pub Vec<&'static str>);

impl AffectedArtefacts for Affected {
    async fn affected(&self, _: &[AdvisoryReference]) -> Result<Vec<String>, FindingsUnavailable> {
        Ok(self.0.iter().map(|digest| (*digest).to_owned()).collect())
    }
}

/// The artefacts of complete composition.
pub struct Complete(pub Vec<&'static str>);

impl CompleteCompositions for Complete {
    async fn complete(&self) -> Result<u64, ReadModelError> {
        Ok(self.0.len() as u64)
    }

    async fn complete_among(&self, digests: &[String]) -> Result<u64, ReadModelError> {
        Ok(digests
            .iter()
            .filter(|digest| self.0.contains(&digest.as_str()))
            .count() as u64)
    }
}

/// `0` artefacts held; those of `1` received once and held no more.
pub struct Held(pub u64, pub Vec<&'static str>);

impl HeldArtefacts for Held {
    async fn held_artefacts(&self) -> Result<u64, HeldArtefactsUnavailable> {
        Ok(self.0)
    }

    async fn unheld(&self) -> Result<Vec<String>, HeldArtefactsUnavailable> {
        Ok(self.1.iter().map(|digest| (*digest).to_owned()).collect())
    }
}

/// Held: `held` artefacts in all, of which `complete` have a complete composition and the
/// advisory is found in `affected`.
async fn answer(
    held: u64,
    complete: Vec<&'static str>,
    affected: Vec<&'static str>,
) -> AffectedAnswer {
    AffectedBy::new(
        Administering(true),
        Known(true),
        Affected(affected),
        Complete(complete),
        Held(held, vec![]),
    )
    .answer(&administrator(), CVE)
    .await
    .expect("every count is readable")
    .expect("the advisory is known")
}

fn counts(answer: &AffectedAnswer) -> (u64, u64, u64) {
    (answer.affected, answer.undetermined, answer.unaffected)
}

#[tokio::test]
async fn never_counts_an_artefact_of_unknown_composition_as_unaffected() {
    let answer = answer(3, vec!["affected", "clean"], vec!["affected"]).await;

    assert_eq!(counts(&answer), (1, 1, 1));
}

#[tokio::test]
async fn counts_artefacts_still_being_analysed_as_undetermined() {
    let answer = answer(5, vec!["clean", "also-clean"], vec![]).await;

    assert_eq!(counts(&answer), (0, 3, 2));
}

#[tokio::test]
async fn counts_an_artefact_of_partial_composition_found_affected_as_affected() {
    let answer = answer(2, vec!["clean"], vec!["partial"]).await;

    assert_eq!(counts(&answer), (1, 0, 1));
}

#[tokio::test]
async fn counts_an_artefact_no_repository_holds_in_no_group() {
    let answer = AffectedBy::new(
        Administering(true),
        Known(true),
        Affected(vec!["held", "gone"]),
        Complete(vec!["held", "gone"]),
        Held(1, vec!["gone"]),
    )
    .answer(&administrator(), CVE)
    .await
    .expect("every count is readable")
    .expect("the advisory is known");

    assert_eq!(counts(&answer), (1, 0, 0));
}

#[tokio::test]
async fn names_the_records_the_id_resolves_to() {
    let answer = answer(1, vec!["affected"], vec!["affected"]).await;

    assert_eq!(answer.advisories, vec![ghsa()]);
}

#[tokio::test]
async fn answers_nothing_for_an_id_no_feed_knows() {
    let answer = AffectedBy::new(
        Administering(true),
        Known(false),
        Affected(vec![]),
        Complete(vec![]),
        Held(0, vec![]),
    )
    .answer(&administrator(), CVE)
    .await
    .expect("every count is readable");

    assert_eq!(answer, None);
}

#[tokio::test]
async fn refuses_a_caller_who_does_not_administer_the_install() {
    let refused = AffectedBy::new(
        Administering(false),
        Known(true),
        Affected(vec![]),
        Complete(vec![]),
        Held(0, vec![]),
    )
    .answer(&administrator(), CVE)
    .await;

    assert!(matches!(refused, Err(AffectedByError::NotAdministrator)));
}
