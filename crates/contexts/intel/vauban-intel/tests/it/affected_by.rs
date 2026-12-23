//! What an advisory affects across every held artefact: an artefact whose composition is not
//! determined is undetermined, never unaffected, and the affected and the undetermined are listed
//! released first.

use uuid::Uuid;
use vauban_composition::contract::{
    CompleteCompositions, CompositionQuality, IncompleteComposition, PartialReason, ReadModelError,
    UnknownReason,
};
use vauban_identity_contract::{Caller, PrincipalId};
use vauban_intel::application::port::{
    AdvisoryReference, AdvisoryResolution, AffectedAccess, AffectedArtefacts, ArtefactFound,
    FeedsAccessError, ResolvedAdvisory,
};
use vauban_intel::application::{
    AffectedAnswer, AffectedArtefact, AffectedBy, AffectedByError, CauseCount, FindAffected, Pages,
    UndeterminedArtefact, UndeterminedCause,
};
use vauban_intel::contract::FindingsUnavailable;
use vauban_registry::contract::{
    ArtefactHoldings, HeldArtefacts, HeldArtefactsUnavailable, Holding, HoldingsError,
};
use vauban_storage::contract::Digest;

const CVE: &str = "CVE-2026-1234";

fn administrator() -> Caller {
    Caller::unscoped(PrincipalId::from_uuid(Uuid::from_u128(7)))
}

pub fn ghsa() -> AdvisoryReference {
    AdvisoryReference {
        feed: "GHSA".to_owned(),
        id: "GHSA-7fh5-64p2-3v2j".to_owned(),
    }
}

/// The digest of the artefact `name` stands for.
pub fn digest(name: &str) -> String {
    let hex: String = name.bytes().map(|byte| format!("{byte:02x}")).collect();
    format!("sha256:{hex:0>64}")
}

/// An install as the question reads it: who may ask, the GHSA the id names, what is held where,
/// what is of complete composition and what the GHSA is found in.
pub struct Install {
    may_ask: bool,
    knows_the_id: bool,
    holdings: Vec<(String, &'static str, bool)>,
    complete: Vec<String>,
    found: Vec<String>,
    unheld: Vec<String>,
    incomplete: Vec<IncompleteComposition>,
}

impl Install {
    pub fn knowing_the_advisory() -> Self {
        Self {
            may_ask: true,
            knows_the_id: true,
            holdings: Vec::new(),
            complete: Vec::new(),
            found: Vec::new(),
            unheld: Vec::new(),
            incomplete: Vec::new(),
        }
    }

    pub fn knowing_no_advisory() -> Self {
        Self {
            knows_the_id: false,
            ..Self::knowing_the_advisory()
        }
    }

    pub fn not_administered_by_the_caller(self) -> Self {
        Self {
            may_ask: false,
            ..self
        }
    }

    pub fn held(mut self, name: &str, repository: &'static str) -> Self {
        self.holdings.push((digest(name), repository, false));
        self
    }

    pub fn released(mut self, name: &str, repository: &'static str) -> Self {
        self.holdings.push((digest(name), repository, true));
        self
    }

    pub fn complete(mut self, name: &str) -> Self {
        self.complete.push(digest(name));
        self
    }

    pub fn partial(mut self, name: &str) -> Self {
        self.incomplete.push(IncompleteComposition {
            artefact_digest: digest(name),
            quality: CompositionQuality::Partial {
                reasons: vec![PartialReason {
                    path: "/var/lib/rpm/rpmdb.sqlite".to_owned(),
                    detail: "unreadable".to_owned(),
                }],
            },
        });
        self
    }

    pub fn without_package_database(mut self, name: &str) -> Self {
        self.incomplete.push(IncompleteComposition {
            artefact_digest: digest(name),
            quality: CompositionQuality::Unknown {
                reason: UnknownReason::NoPackageDatabase,
            },
        });
        self
    }

    pub fn found_in(mut self, name: &str) -> Self {
        self.found.push(digest(name));
        self
    }

    /// Received once, of complete composition, found affected, and held by no repository now.
    pub fn no_longer_held(mut self, name: &str) -> Self {
        self.unheld.push(digest(name));
        self.complete.push(digest(name));
        self.found.push(digest(name));
        self
    }
}

impl AffectedAccess for &Install {
    async fn may_ask(&self, _: &Caller) -> Result<bool, FeedsAccessError> {
        Ok(self.may_ask)
    }
}

impl AdvisoryResolution for &Install {
    async fn resolve(&self, _: &str) -> Result<Vec<ResolvedAdvisory>, FindingsUnavailable> {
        Ok(self
            .knows_the_id
            .then(|| ResolvedAdvisory {
                advisory: ghsa(),
                is_withdrawn: false,
                is_no_longer_listed: false,
            })
            .into_iter()
            .collect())
    }
}

impl AffectedArtefacts for &Install {
    async fn affected(
        &self,
        _: &[AdvisoryReference],
    ) -> Result<Vec<ArtefactFound>, FindingsUnavailable> {
        Ok(self
            .found
            .iter()
            .map(|digest| ArtefactFound {
                digest: digest.clone(),
                advisories: vec![ghsa()],
            })
            .collect())
    }
}

impl CompleteCompositions for &Install {
    async fn complete(&self) -> Result<u64, ReadModelError> {
        Ok(self.complete.len() as u64)
    }

    async fn complete_among(&self, digests: &[String]) -> Result<u64, ReadModelError> {
        Ok(digests
            .iter()
            .filter(|digest| self.complete.contains(digest))
            .count() as u64)
    }

    async fn incomplete(&self) -> Result<Vec<IncompleteComposition>, ReadModelError> {
        Ok(self.incomplete.clone())
    }
}

impl HeldArtefacts for &Install {
    async fn held_artefacts(&self) -> Result<u64, HeldArtefactsUnavailable> {
        let mut held: Vec<&String> = self.holdings.iter().map(|(digest, ..)| digest).collect();
        held.sort();
        held.dedup();
        Ok(held.len() as u64)
    }

    async fn unheld(&self) -> Result<Vec<String>, HeldArtefactsUnavailable> {
        Ok(self.unheld.clone())
    }
}

impl ArtefactHoldings for &Install {
    async fn held(&self, digests: &[Digest]) -> Result<Vec<Holding>, HoldingsError> {
        let asked: Vec<String> = digests.iter().map(Digest::to_string).collect();
        Ok(self
            .holdings
            .iter()
            .filter(|(digest, ..)| asked.contains(digest))
            .map(|(digest, repository, is_released)| Holding {
                digest: digest.parse().expect("a well-formed digest"),
                repository: (*repository).to_owned(),
                authority: Uuid::nil(),
                is_released: *is_released,
                aged_from: time::OffsetDateTime::UNIX_EPOCH,
            })
            .collect())
    }
}

async fn asked_of(install: &Install, pages: Pages) -> Option<AffectedAnswer> {
    AffectedBy::new(install, install, install, install, install)
        .answer(&administrator(), CVE, pages)
        .await
        .expect("the install is readable")
}

async fn answer(install: &Install) -> AffectedAnswer {
    asked_of(install, Pages::default())
        .await
        .expect("the advisory is known")
}

fn counts(answer: &AffectedAnswer) -> (u64, u64, u64) {
    (
        answer.affected.count,
        answer.undetermined.count,
        answer.unaffected,
    )
}

fn listed(answer: &AffectedAnswer) -> Vec<String> {
    answer
        .affected
        .artefacts
        .iter()
        .map(|artefact| artefact.digest.clone())
        .collect()
}

#[tokio::test]
async fn never_counts_an_artefact_of_unknown_composition_as_unaffected() {
    let install = Install::knowing_the_advisory()
        .held("affected", "team/app")
        .held("clean", "team/app")
        .held("unknown", "team/app")
        .complete("affected")
        .complete("clean")
        .found_in("affected");

    assert_eq!(counts(&answer(&install).await), (1, 1, 1));
}

#[tokio::test]
async fn counts_artefacts_still_being_analysed_as_undetermined() {
    let install = Install::knowing_the_advisory()
        .held("clean", "team/app")
        .held("analysing", "team/app")
        .complete("clean");

    assert_eq!(counts(&answer(&install).await), (0, 1, 1));
}

#[tokio::test]
async fn counts_an_artefact_of_partial_composition_found_affected_as_affected() {
    let install = Install::knowing_the_advisory()
        .held("partial", "team/app")
        .found_in("partial");

    assert_eq!(counts(&answer(&install).await), (1, 0, 0));
}

#[tokio::test]
async fn counts_an_artefact_no_repository_holds_in_no_group() {
    let install = Install::knowing_the_advisory()
        .held("affected", "team/app")
        .complete("affected")
        .found_in("affected")
        .no_longer_held("gone");

    assert_eq!(counts(&answer(&install).await), (1, 0, 0));
}

#[tokio::test]
async fn lists_each_affected_artefact_with_its_repositories_and_the_records_found_in_it() {
    let install = Install::knowing_the_advisory()
        .held("affected", "team/app")
        .released("affected", "released/app")
        .found_in("affected");

    assert_eq!(
        answer(&install).await.affected.artefacts,
        vec![AffectedArtefact {
            digest: digest("affected"),
            repositories: vec!["released/app".to_owned(), "team/app".to_owned()],
            is_released: true,
            advisories: vec![ghsa()],
        }]
    );
}

#[tokio::test]
async fn lists_released_artefacts_first() {
    let install = Install::knowing_the_advisory()
        .held("a-team-build", "team/app")
        .released("b-release", "released/app")
        .found_in("a-team-build")
        .found_in("b-release");

    assert_eq!(
        listed(&answer(&install).await),
        vec![digest("b-release"), digest("a-team-build")]
    );
}

#[tokio::test]
async fn lists_no_artefact_no_repository_holds() {
    let install = Install::knowing_the_advisory().no_longer_held("gone");

    assert_eq!(listed(&answer(&install).await), Vec::<String>::new());
}

fn fifty_one_affected() -> Install {
    (0..51).fold(Install::knowing_the_advisory(), |install, n| {
        let name = format!("build-{n:02}");
        install.held(&name, "team/app").found_in(&name)
    })
}

#[tokio::test]
async fn lists_fifty_affected_artefacts_a_page_and_leads_to_the_next() {
    let install = fifty_one_affected();

    let first = answer(&install).await;

    assert_eq!(
        (
            first.affected.artefacts.len(),
            first.affected.next.is_some()
        ),
        (50, true)
    );
}

#[tokio::test]
async fn the_next_page_lists_the_affected_artefacts_after_the_last_one_listed() {
    let install = fifty_one_affected();
    let first = answer(&install).await;

    let next = asked_of(
        &install,
        Pages {
            affected_after: first.affected.next,
            ..Pages::default()
        },
    )
    .await
    .expect("the advisory is known");

    assert_eq!(
        (listed(&next), next.affected.next),
        (vec![digest("build-50")], None)
    );
}

#[tokio::test]
async fn names_the_records_the_id_resolves_to() {
    let install = Install::knowing_the_advisory();

    assert_eq!(
        answer(&install).await.advisories,
        vec![ResolvedAdvisory {
            advisory: ghsa(),
            is_withdrawn: false,
            is_no_longer_listed: false
        }]
    );
}

#[tokio::test]
async fn answers_nothing_for_an_id_no_feed_knows() {
    let install = Install::knowing_no_advisory();

    assert_eq!(asked_of(&install, Pages::default()).await, None);
}

#[tokio::test]
async fn refuses_a_caller_who_does_not_administer_the_install() {
    let install = Install::knowing_the_advisory().not_administered_by_the_caller();

    let refused = AffectedBy::new(&install, &install, &install, &install, &install)
        .answer(&administrator(), CVE, Pages::default())
        .await;

    assert!(matches!(refused, Err(AffectedByError::NotAdministrator)));
}

fn undetermined(answer: &AffectedAnswer) -> Vec<String> {
    answer
        .undetermined
        .artefacts
        .iter()
        .map(|artefact| artefact.digest.clone())
        .collect()
}

fn cause(cause: UndeterminedCause, count: u64) -> CauseCount {
    CauseCount { cause, count }
}

#[tokio::test]
async fn lists_an_undetermined_artefact_with_its_repositories_and_why() {
    let install = Install::knowing_the_advisory()
        .held("partial", "team/app")
        .partial("partial");

    assert_eq!(
        answer(&install).await.undetermined.artefacts,
        vec![UndeterminedArtefact {
            digest: digest("partial"),
            repositories: vec!["team/app".to_owned()],
            is_released: false,
            cause: UndeterminedCause::PartialComposition,
        }]
    );
}

#[tokio::test]
async fn never_lists_an_artefact_found_affected_as_undetermined() {
    let install = Install::knowing_the_advisory()
        .held("partial", "team/app")
        .partial("partial")
        .found_in("partial");

    assert_eq!(undetermined(&answer(&install).await), Vec::<String>::new());
}

#[tokio::test]
async fn never_lists_an_artefact_no_repository_holds_as_undetermined() {
    let install = Install::knowing_the_advisory().partial("gone");

    assert_eq!(undetermined(&answer(&install).await), Vec::<String>::new());
}

#[tokio::test]
async fn lists_released_undetermined_artefacts_first() {
    let install = Install::knowing_the_advisory()
        .held("a-team-build", "team/app")
        .released("b-release", "released/app")
        .partial("a-team-build")
        .without_package_database("b-release");

    assert_eq!(
        undetermined(&answer(&install).await),
        vec![digest("b-release"), digest("a-team-build")]
    );
}

#[tokio::test]
async fn counts_the_artefacts_not_yet_analysed_without_naming_them() {
    let install = Install::knowing_the_advisory().held("analysing", "team/app");

    let answer = answer(&install).await;

    assert_eq!(
        (answer.undetermined.causes.clone(), undetermined(&answer)),
        (vec![cause(UndeterminedCause::NotAnalysed, 1)], Vec::new())
    );
}

#[tokio::test]
async fn breaks_the_undetermined_down_by_why_each_is_undetermined() {
    let install = Install::knowing_the_advisory()
        .held("analysing", "team/app")
        .held("partial", "team/app")
        .held("also-partial", "team/app")
        .held("bare", "team/app")
        .partial("partial")
        .partial("also-partial")
        .without_package_database("bare");

    assert_eq!(
        answer(&install).await.undetermined.causes,
        vec![
            cause(UndeterminedCause::NotAnalysed, 1),
            cause(UndeterminedCause::PartialComposition, 2),
            cause(UndeterminedCause::NoPackageDatabase, 1),
        ]
    );
}

fn fifty_one_partial() -> Install {
    (0..51).fold(Install::knowing_the_advisory(), |install, n| {
        let name = format!("build-{n:02}");
        install.held(&name, "team/app").partial(&name)
    })
}

#[tokio::test]
async fn the_next_page_lists_the_undetermined_artefacts_after_the_last_one_listed() {
    let install = fifty_one_partial();
    let first = answer(&install).await;

    let next = asked_of(
        &install,
        Pages {
            undetermined_after: first.undetermined.next.clone(),
            ..Pages::default()
        },
    )
    .await
    .expect("the advisory is known");

    assert_eq!(
        (
            first.undetermined.artefacts.len(),
            undetermined(&next),
            next.undetermined.next
        ),
        (50, vec![digest("build-50")], None)
    );
}
