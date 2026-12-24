//! What an advisory affects across every held artefact: an artefact whose composition is not
//! determined is undetermined, never unaffected, and the affected and the undetermined are listed
//! released first.

use std::collections::HashMap;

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
    AffectedAnswer, AffectedArtefact, AffectedBy, CauseCount, FindAffected, Pages,
    UndeterminedArtefact, UndeterminedCause,
};
use vauban_intel::contract::FindingsUnavailable;
use vauban_policy_contract::{ArtefactsJudgedOnClaims, JudgedOnClaims, JudgedOnClaimsUnavailable};
use vauban_registry::contract::{
    ArtefactHoldings, HeldArtefact, HeldArtefactsUnavailable, HeldUnder, Holding, HoldingsError,
    Placement, PlacementsAmong, PlacementsError, ReadableAuthorities,
    ReadableAuthoritiesUnavailable,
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

/// The record a distribution writes for the `n`th package an id concerns.
pub fn of_a_package(n: usize) -> AdvisoryReference {
    AdvisoryReference {
        feed: "Wolfi".to_owned(),
        id: format!("CGA-{n:04}"),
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
    /// The repositories the caller may read, who does not administer the install.
    readable: Vec<&'static str>,
    knows_the_id: bool,
    /// The records the id names besides the GHSA.
    also_named: Vec<AdvisoryReference>,
    holdings: Vec<(String, &'static str, bool)>,
    complete: Vec<String>,
    found: Vec<(String, AdvisoryReference)>,
    attachments: Vec<String>,
    incomplete: Vec<IncompleteComposition>,
    judged_on_claims: Vec<(String, &'static str)>,
}

impl Install {
    pub fn knowing_the_advisory() -> Self {
        Self {
            may_ask: true,
            readable: Vec::new(),
            knows_the_id: true,
            also_named: Vec::new(),
            holdings: Vec::new(),
            complete: Vec::new(),
            found: Vec::new(),
            attachments: Vec::new(),
            incomplete: Vec::new(),
            judged_on_claims: Vec::new(),
        }
    }

    pub fn knowing_no_advisory() -> Self {
        Self {
            knows_the_id: false,
            ..Self::knowing_the_advisory()
        }
    }

    /// Asked by a reader of `repositories` alone, who does not administer the install.
    pub fn read_by_a_reader_of(self, repositories: &[&'static str]) -> Self {
        Self {
            may_ask: false,
            readable: repositories.to_vec(),
            ..self
        }
    }

    pub fn held(mut self, name: &str, repository: &'static str) -> Self {
        self.holdings.push((digest(name), repository, false));
        self
    }

    /// Held in `repository` as a signature, an attestation or an SBOM of an image there.
    pub fn attached(mut self, name: &str, repository: &'static str) -> Self {
        self.attachments.push(digest(name));
        self.held(name, repository)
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

    /// Its latest verdict in `repository` judged on the SBOM its publisher signed.
    pub fn judged_on_a_supplied_sbom(mut self, name: &str, repository: &'static str) -> Self {
        self.judged_on_claims.push((digest(name), repository));
        self
    }

    pub fn found_in(mut self, name: &str) -> Self {
        self.found.push((digest(name), ghsa()));
        self
    }

    /// The id also names `count` records as a distribution writes them, one for each package.
    pub fn also_naming(mut self, count: usize) -> Self {
        self.also_named = (0..count).map(of_a_package).collect();
        self
    }

    pub fn found_in_by(mut self, name: &str, advisory: AdvisoryReference) -> Self {
        self.found.push((digest(name), advisory));
        self
    }

    /// Received once, of complete composition, found affected, and held by no repository now.
    pub fn no_longer_held(mut self, name: &str) -> Self {
        self.complete.push(digest(name));
        self.found.push((digest(name), ghsa()));
        self
    }
}

impl AffectedAccess for &Install {
    async fn may_ask(&self, _: &Caller) -> Result<bool, FeedsAccessError> {
        Ok(self.may_ask)
    }
}

/// The declared repository whose grants reach `repository`: one of its own, by its name.
fn authority_of(repository: &str) -> Uuid {
    Uuid::from_u128(repository.bytes().fold(1, |hash: u128, byte| {
        hash.wrapping_mul(31).wrapping_add(u128::from(byte))
    }))
}

impl ReadableAuthorities for &Install {
    async fn readable(&self, _: &Caller) -> Result<Vec<Uuid>, ReadableAuthoritiesUnavailable> {
        Ok(self
            .readable
            .iter()
            .map(|name| authority_of(name))
            .collect())
    }
}

impl HeldUnder for &Install {
    async fn held_under(
        &self,
        authorities: Option<&[Uuid]>,
    ) -> Result<Vec<HeldArtefact>, HeldArtefactsUnavailable> {
        let mut held: HashMap<&String, bool> = HashMap::new();
        for (digest, repository, is_released) in &self.holdings {
            let is_asked =
                authorities.is_none_or(|asked| asked.contains(&authority_of(repository)));
            if is_asked && !self.attachments.contains(digest) {
                *held.entry(digest).or_default() |= is_released;
            }
        }
        Ok(held
            .into_iter()
            .map(|(digest, is_released)| HeldArtefact {
                digest: digest.clone(),
                is_released,
            })
            .collect())
    }
}

impl ArtefactHoldings for &Install {
    async fn held(&self, digests: &[Digest]) -> Result<Vec<Holding>, HoldingsError> {
        Ok(self
            .holdings
            .iter()
            .filter_map(|(digest, repository, is_released)| {
                let digest: Digest = digest.parse().expect("a well-formed digest");
                digests.contains(&digest).then(|| Holding {
                    digest,
                    repository: (*repository).to_owned(),
                    authority: authority_of(repository),
                    is_released: *is_released,
                    aged_from: time::OffsetDateTime::UNIX_EPOCH,
                })
            })
            .collect())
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
            .chain(self.also_named.iter().map(|advisory| ResolvedAdvisory {
                advisory: advisory.clone(),
                is_withdrawn: false,
                is_no_longer_listed: false,
            }))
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
            .map(|(digest, advisory)| ArtefactFound {
                digest: digest.clone(),
                advisories: vec![advisory.clone()],
            })
            .collect())
    }
}

impl CompleteCompositions for &Install {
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

impl ArtefactsJudgedOnClaims for &Install {
    async fn judged_on_claims(&self) -> Result<Vec<JudgedOnClaims>, JudgedOnClaimsUnavailable> {
        Ok(self
            .judged_on_claims
            .iter()
            .map(|(digest, repository)| JudgedOnClaims {
                repository: (*repository).to_owned(),
                digest: digest.clone(),
            })
            .collect())
    }
}

/// Every artefact is an image under the tag `1.0`.
impl PlacementsAmong for &Install {
    async fn placements_among(
        &self,
        digests: &[Digest],
    ) -> Result<HashMap<Digest, Vec<Placement>>, PlacementsError> {
        let mut placements: HashMap<Digest, Vec<Placement>> = HashMap::new();
        for (digest, repository, is_released) in &self.holdings {
            let digest: Digest = digest.parse().expect("a well-formed digest");
            if digests.contains(&digest) {
                placements.entry(digest).or_default().push(Placement {
                    repository: (*repository).to_owned(),
                    authority: authority_of(repository),
                    media_type: "application/vnd.oci.image.manifest.v1+json".to_owned(),
                    tags: vec!["1.0".to_owned()],
                    is_released: *is_released,
                    pushed_at: time::OffsetDateTime::UNIX_EPOCH,
                    aged_from: time::OffsetDateTime::UNIX_EPOCH,
                    package: None,
                });
            }
        }
        Ok(placements)
    }
}

async fn asked_of(install: &Install, pages: Pages) -> Option<AffectedAnswer> {
    AffectedBy::new(
        install, install, install, install, install, install, install, install,
    )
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

/// Where the artefact `name` stands for is said to be held, and its tags there.
fn placed(answer: &AffectedAnswer, name: &str) -> Vec<(String, Vec<String>)> {
    let held = answer.placements.get(&digest(name)).into_iter().flatten();
    held.map(|placement| (placement.repository.clone(), placement.tags.clone()))
        .collect()
}

fn under_one_tag(repository: &str) -> (String, Vec<String>) {
    (repository.to_owned(), vec!["1.0".to_owned()])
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
async fn counts_what_is_attached_to_an_image_in_no_group() {
    let install = Install::knowing_the_advisory()
        .held("image", "team/app")
        .complete("image")
        .attached("signature", "team/app")
        .attached("sbom", "team/app")
        .complete("sbom")
        .found_in("sbom");

    assert_eq!(counts(&answer(&install).await), (0, 0, 1));
}

#[tokio::test]
async fn counts_and_lists_nothing_attached_to_an_image() {
    let install = Install::knowing_the_advisory()
        .attached("found", "team/app")
        .found_in("found")
        .attached("partial", "team/app")
        .partial("partial");

    let answer = answer(&install).await;

    assert_eq!(
        (counts(&answer), listed(&answer), undetermined(&answer)),
        ((0, 0, 0), Vec::<String>::new(), Vec::new())
    );
}

#[tokio::test]
async fn answers_a_reader_over_nothing_attached_to_an_image() {
    let install = Install::knowing_the_advisory()
        .attached("found", "team/app")
        .found_in("found")
        .attached("partial", "team/app")
        .partial("partial")
        .read_by_a_reader_of(&["team/app"]);

    let answer = answer(&install).await;

    assert_eq!(
        (counts(&answer), listed(&answer), undetermined(&answer)),
        ((0, 0, 0), Vec::<String>::new(), Vec::new())
    );
}

#[tokio::test]
async fn names_where_each_artefact_listed_is_held_and_its_tags_there() {
    let install = Install::knowing_the_advisory()
        .held("affected", "team/app")
        .released("affected", "released/app")
        .found_in("affected")
        .held("partial", "team/base")
        .partial("partial");

    let answer = answer(&install).await;

    assert_eq!(
        (placed(&answer, "affected"), placed(&answer, "partial")),
        (
            vec![under_one_tag("team/app"), under_one_tag("released/app")],
            vec![under_one_tag("team/base")]
        )
    );
}

#[tokio::test]
async fn lists_each_affected_artefact_with_the_records_found_in_it() {
    let install = Install::knowing_the_advisory()
        .held("affected", "team/app")
        .released("affected", "released/app")
        .found_in("affected");

    assert_eq!(
        answer(&install).await.affected.artefacts,
        vec![AffectedArtefact {
            digest: digest("affected"),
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
async fn answers_a_reader_over_the_artefacts_in_the_repositories_they_may_read() {
    let install = Install::knowing_the_advisory()
        .held("theirs", "team/app")
        .held("not-theirs", "other/app")
        .found_in("theirs")
        .found_in("not-theirs")
        .read_by_a_reader_of(&["team/app"]);

    let answer = answer(&install).await;

    assert_eq!(
        (listed(&answer), answer.affected.count),
        (vec![digest("theirs")], 1)
    );
}

#[tokio::test]
async fn names_to_a_reader_only_the_repositories_they_may_read_that_hold_an_artefact() {
    let install = Install::knowing_the_advisory()
        .held("affected", "team/app")
        .held("affected", "secret/app")
        .found_in("affected")
        .read_by_a_reader_of(&["team/app"]);

    assert_eq!(
        placed(&answer(&install).await, "affected"),
        [under_one_tag("team/app")]
    );
}

#[tokio::test]
async fn counts_a_reader_s_undetermined_and_unaffected_over_what_they_may_read() {
    let install = Install::knowing_the_advisory()
        .held("affected", "team/app")
        .held("clean", "team/app")
        .held("unknown", "team/app")
        .held("clean-elsewhere", "other/app")
        .held("unknown-elsewhere", "other/app")
        .complete("affected")
        .complete("clean")
        .complete("clean-elsewhere")
        .found_in("affected")
        .read_by_a_reader_of(&["team/app"]);

    assert_eq!(counts(&answer(&install).await), (1, 1, 1));
}

#[tokio::test]
async fn answers_a_reader_who_may_read_no_repository_that_nothing_is_affected() {
    let install = Install::knowing_the_advisory()
        .held("affected", "team/app")
        .complete("affected")
        .found_in("affected")
        .read_by_a_reader_of(&[]);

    let answer = answer(&install).await;

    assert_eq!(
        (counts(&answer), listed(&answer), answer.advisories.len()),
        ((0, 0, 0), Vec::<String>::new(), 1)
    );
}

#[tokio::test]
async fn lists_no_undetermined_artefact_a_reader_may_not_read() {
    let install = Install::knowing_the_advisory()
        .held("partial", "other/app")
        .partial("partial")
        .read_by_a_reader_of(&["team/app"]);

    assert!(undetermined(&answer(&install).await).is_empty());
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
async fn lists_an_undetermined_artefact_with_why() {
    let install = Install::knowing_the_advisory()
        .held("partial", "team/app")
        .partial("partial");

    assert_eq!(
        answer(&install).await.undetermined.artefacts,
        vec![UndeterminedArtefact {
            digest: digest("partial"),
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

fn records_listed(answer: &AffectedAnswer) -> Vec<String> {
    answer
        .advisories
        .iter()
        .map(|resolved| resolved.advisory.id.clone())
        .collect()
}

#[tokio::test]
async fn lists_ten_of_the_records_an_id_names_and_counts_the_others() {
    let install = Install::knowing_the_advisory().also_naming(3_000);

    let answer = answer(&install).await;

    assert_eq!(
        (answer.advisories.len(), answer.more_advisories),
        (10, 2_991)
    );
}

#[tokio::test]
async fn lists_every_record_found_in_what_is_held_first_however_many() {
    let found: Vec<usize> = (100..112).collect();
    let install = found.iter().fold(
        Install::knowing_the_advisory()
            .also_naming(200)
            .held("app", "team/app"),
        |install, n| install.found_in_by("app", of_a_package(*n)),
    );

    let answer = answer(&install).await;

    let expected: Vec<String> = found.iter().map(|n| of_a_package(*n).id).collect();
    assert_eq!(
        (records_listed(&answer), answer.more_advisories),
        (expected, 189)
    );
}

#[tokio::test]
async fn never_says_a_record_is_found_where_the_caller_may_not_read() {
    let install = Install::knowing_the_advisory()
        .also_naming(20)
        .held("secret", "team/secret")
        .found_in_by("secret", of_a_package(19))
        .read_by_a_reader_of(&["team/app"]);

    let listed = records_listed(&answer(&install).await);

    assert!(!listed.contains(&of_a_package(19).id), "{listed:?}");
}

#[tokio::test]
async fn counts_an_undetermined_artefact_judged_on_a_supplied_sbom() {
    let install = Install::knowing_the_advisory()
        .held("supplied", "team/app")
        .held("unknown", "team/app")
        .without_package_database("supplied")
        .without_package_database("unknown")
        .judged_on_a_supplied_sbom("supplied", "team/app");

    assert_eq!(answer(&install).await.judged_on_supplied, 1);
}

#[tokio::test]
async fn counts_none_judged_on_a_supplied_sbom_where_no_verdict_was() {
    let install = Install::knowing_the_advisory()
        .held("unknown", "team/app")
        .without_package_database("unknown");

    assert_eq!(answer(&install).await.judged_on_supplied, 0);
}

#[tokio::test]
async fn counts_an_artefact_judged_on_a_supplied_sbom_in_two_repositories_once() {
    let install = Install::knowing_the_advisory()
        .held("supplied", "team/app")
        .held("supplied", "team/mirror")
        .without_package_database("supplied")
        .judged_on_a_supplied_sbom("supplied", "team/app")
        .judged_on_a_supplied_sbom("supplied", "team/mirror");

    assert_eq!(answer(&install).await.judged_on_supplied, 1);
}

#[tokio::test]
async fn never_counts_for_a_reader_an_artefact_judged_on_a_supplied_sbom_only_where_they_may_not_read()
 {
    let install = Install::knowing_the_advisory()
        .read_by_a_reader_of(&["team/app"])
        .held("supplied", "team/app")
        .held("supplied", "other/app")
        .without_package_database("supplied")
        .judged_on_a_supplied_sbom("supplied", "other/app");

    assert_eq!(answer(&install).await.judged_on_supplied, 0);
}

#[tokio::test]
async fn never_counts_an_artefact_no_repository_holds_as_judged_on_a_supplied_sbom() {
    let install = Install::knowing_the_advisory()
        .without_package_database("supplied")
        .judged_on_a_supplied_sbom("supplied", "team/app");

    assert_eq!(answer(&install).await.judged_on_supplied, 0);
}
