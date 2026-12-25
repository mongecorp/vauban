//! Where a rule requires a provenance, that of an index the repository holds listing the artefact
//! counts as its own would, and what it was judged on names that index.

use time::OffsetDateTime;
use time::macros::datetime;
use uuid::Uuid;
use vauban_composition::contract::CompositionQuality;
use vauban_policy::application::port::{Evidence, ProvenanceEvidence};
use vauban_policy::domain::{
    ArtefactFacts, AuthoredRule, Decision, Denial, IndexProvenances, Judged, Policy,
    ProvenanceShortfall, Rule,
};
use vauban_policy::infrastructure::StandingEvidence;
use vauban_provenance::contract::{
    AttachedProvenance, AttachmentsReading, AttestationStanding, HeldUnder, ProvenanceRead,
    ProvenanceStandings, ReadModelError, SignatureStanding, SignatureStandings, StandingUnderTrust,
};
use vauban_registry::contract::{ArtefactAttachments, ListingIndexes, PlacementsError};
use vauban_storage::contract::Digest;

use crate::supply_read::SupplyRead;

const NOW: OffsetDateTime = datetime!(2026-12-05 12:00 UTC);
const APP: &str = "team/app";
const AUTHORITY: Uuid = Uuid::from_u128(7);
const BUILDER: &str = "https://ci.example/builder";
const ANOTHER_BUILDER: &str = "https://ci.example/another-builder";
const SOURCE: &str = "git+https://git.example/app";
const ANOTHER_SOURCE: &str = "git+https://git.example/fork";
const OWN: &str = "the artefact's own attestation";
const OF_THE_INDEX: &str = "the index's attestation";
const INDEX: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn trusted() -> AttestationStanding {
    AttestationStanding::Trusted {
        identity: "release".to_owned(),
        issuer: "https://issuer.example".to_owned(),
    }
}

fn signed_by_a_stranger() -> AttestationStanding {
    AttestationStanding::SignedByUntrusted {
        identity: "a stranger".to_owned(),
        issuer: "https://issuer.example".to_owned(),
    }
}

fn awaiting_its_algorithm() -> AttestationStanding {
    AttestationStanding::Unaccepted {
        why: "its algorithm is not read yet".to_owned(),
        is_yet_to_read: true,
    }
}

fn provenance(
    attestation: &str,
    (builder, source): (&str, &str),
    standing: AttestationStanding,
) -> ProvenanceRead {
    ProvenanceRead::Attached(vec![AttachedProvenance {
        attestation_digest: attestation.to_owned(),
        builder: builder.to_owned(),
        source: source.to_owned(),
        standing,
    }])
}

fn none() -> ProvenanceRead {
    ProvenanceRead::Attached(Vec::new())
}

/// An artefact with the provenance `own`, listed by [`INDEX`] with the provenance `of_the_index`.
fn listed(own: ProvenanceRead, of_the_index: ProvenanceRead) -> ArtefactFacts {
    ArtefactFacts {
        artefact: format!("sha256:{}", "aa".repeat(32)),
        repository: APP.to_owned(),
        authority: AUTHORITY,
        waivers: vec![],
        composition: CompositionQuality::Complete,
        is_composed: true,
        findings: vec![],
        occurrences: vec![],
        signature: SignatureStanding::TrustedKey {
            fingerprint: "sha256:key".to_owned(),
        },
        trusted_by: None,
        signed_index: None,
        provenance: own,
        index_provenances: vec![IndexProvenances {
            index: INDEX.to_owned(),
            provenance: of_the_index,
        }],
        aged_from: NOW,
        advisories_refreshed_at: NOW,
        supplied: None,
    }
}

fn rule(id: &str, builder: &str) -> AuthoredRule {
    AuthoredRule {
        id: id.to_owned(),
        author: "alice".to_owned(),
        modified_at: NOW,
        disabled_for: vec![],
        rule: Rule::ProvenanceRequired {
            builder: Some(builder.to_owned()),
            source: Some(SOURCE.to_owned()),
        },
    }
}

/// Requires a provenance by [`BUILDER`] from [`SOURCE`].
fn requiring() -> Policy {
    Policy::new(vec![rule("built-by-us", BUILDER)]).expect("one rule")
}

/// The denial `facts` meet, if any, and the index they are judged on.
fn judged(facts: &ArtefactFacts) -> (Option<Box<Denial>>, Option<String>) {
    let judged = Judged {
        repository: APP.to_owned(),
        artefact: facts.artefact.clone(),
        advisory_set: 1,
    };
    let denial = match requiring().decide(facts, judged, NOW) {
        Decision::NonCompliant(denial) => Some(denial),
        _ => None,
    };
    (denial, requiring().provenance_index(facts))
}

/// The attestation the refusal of `facts` names, and the index they are judged on.
fn refused_on(facts: &ArtefactFacts) -> (Option<String>, Option<String>) {
    let (denial, index) = judged(facts);
    let attestation = match denial.and_then(|denial| denial.provenance) {
        Some(
            ProvenanceShortfall::BuiltElsewhere { attestation, .. }
            | ProvenanceShortfall::SignedByUntrusted { attestation, .. }
            | ProvenanceShortfall::Unverified { attestation, .. },
        ) => Some(attestation),
        _ => None,
    };
    (attestation, index)
}

#[test]
fn an_artefact_without_provenance_is_accepted_on_that_of_an_index_listing_it() {
    let of_the_index = provenance(OF_THE_INDEX, (BUILDER, SOURCE), trusted());

    let judged = judged(&listed(none(), of_the_index));

    assert_eq!(judged, (None, Some(INDEX.to_owned())));
}

#[test]
fn an_artefact_built_elsewhere_is_accepted_on_the_provenance_of_an_index_listing_it() {
    let own = provenance(OWN, (ANOTHER_BUILDER, SOURCE), trusted());
    let of_the_index = provenance(OF_THE_INDEX, (BUILDER, SOURCE), trusted());

    let judged = judged(&listed(own, of_the_index));

    assert_eq!(judged, (None, Some(INDEX.to_owned())));
}

#[test]
fn an_artefact_s_own_provenance_counts_before_that_of_an_index_listing_it() {
    let own = provenance(OWN, (BUILDER, SOURCE), trusted());
    let of_the_index = provenance(OF_THE_INDEX, (BUILDER, SOURCE), trusted());

    let judged = judged(&listed(own, of_the_index));

    assert_eq!(judged, (None, None));
}

#[test]
fn the_builder_of_one_provenance_and_the_source_of_another_do_not_count_together() {
    let own = provenance(OWN, (BUILDER, ANOTHER_SOURCE), trusted());
    let of_the_index = provenance(OF_THE_INDEX, (ANOTHER_BUILDER, SOURCE), trusted());

    let refused = refused_on(&listed(own, of_the_index));

    assert_eq!(refused, (Some(OWN.to_owned()), None));
}

#[test]
fn an_index_s_provenance_a_stranger_signed_does_not_count() {
    let of_the_index = provenance(OF_THE_INDEX, (BUILDER, SOURCE), signed_by_a_stranger());

    let (denial, _) = judged(&listed(none(), of_the_index));

    assert!(denial.is_some());
}

#[test]
fn an_artefact_keeps_its_own_shortfall_beside_an_index_built_elsewhere() {
    let own = provenance(OWN, (BUILDER, SOURCE), signed_by_a_stranger());
    let of_the_index = provenance(OF_THE_INDEX, (ANOTHER_BUILDER, SOURCE), trusted());

    let refused = refused_on(&listed(own, of_the_index));

    assert_eq!(refused, (Some(OWN.to_owned()), None));
}

#[test]
fn an_artefact_without_provenance_is_refused_for_the_shortfall_of_an_index_listing_it() {
    let of_the_index = provenance(OF_THE_INDEX, (ANOTHER_BUILDER, SOURCE), trusted());

    let refused = refused_on(&listed(none(), of_the_index));

    assert_eq!(
        refused,
        (Some(OF_THE_INDEX.to_owned()), Some(INDEX.to_owned()))
    );
}

#[test]
fn an_artefact_built_elsewhere_awaits_the_algorithm_of_an_index_s_provenance() {
    let own = provenance(OWN, (ANOTHER_BUILDER, SOURCE), trusted());
    let of_the_index = provenance(OF_THE_INDEX, (BUILDER, SOURCE), awaiting_its_algorithm());

    let (denial, index) = judged(&listed(own, of_the_index));

    let is_awaiting = denial.is_some_and(|denial| denial.is_awaiting_what_is_not_read());
    assert_eq!((is_awaiting, index), (true, Some(INDEX.to_owned())));
}

#[test]
fn an_index_built_elsewhere_is_not_awaited() {
    let own = provenance(OWN, (BUILDER, SOURCE), signed_by_a_stranger());
    let elsewhere = (ANOTHER_BUILDER, SOURCE);
    let of_the_index = provenance(OF_THE_INDEX, elsewhere, awaiting_its_algorithm());

    let refused = refused_on(&listed(own, of_the_index));

    assert_eq!(refused, (Some(OWN.to_owned()), None));
}

#[test]
fn an_artefact_whose_upstream_is_to_ask_is_not_refused_for_an_index_s_shortfall() {
    let of_the_index = provenance(OF_THE_INDEX, (ANOTHER_BUILDER, SOURCE), trusted());

    let (denial, index) = judged(&listed(ProvenanceRead::UpstreamNotAsked, of_the_index));

    let is_awaiting = denial.is_some_and(|denial| denial.is_awaiting_what_is_not_read());
    assert_eq!((is_awaiting, index), (true, None));
}

#[test]
fn the_index_named_is_that_of_the_rule_an_artefact_falls_short_of() {
    let own = provenance(OWN, (ANOTHER_BUILDER, ANOTHER_SOURCE), trusted());
    let of_the_index = provenance(OF_THE_INDEX, (BUILDER, SOURCE), trusted());
    let both = vec![
        rule("built-by-us", BUILDER),
        rule("built-elsewhere", "https://ci.example/a-third"),
    ];
    let policy = Policy::new(both).expect("two rules");

    let index = policy.provenance_index(&listed(own, of_the_index));

    assert_eq!(index, None);
}

/// Everything signed by whom [`AUTHORITY`] trusts, the index alone carrying a provenance.
struct AttestedOnTheIndex;

impl SignatureStandings for AttestedOnTheIndex {
    async fn standing(&self, _: &HeldUnder) -> Result<StandingUnderTrust, ReadModelError> {
        Ok(StandingUnderTrust {
            standing: SignatureStanding::TrustedKey {
                fingerprint: "sha256:key".to_owned(),
            },
            trusted_by: None,
        })
    }
}

impl ProvenanceStandings for AttestedOnTheIndex {
    async fn provenances(&self, held: &HeldUnder) -> Result<ProvenanceRead, ReadModelError> {
        if held.artefact != INDEX {
            return Ok(none());
        }
        let standing = if held.authority == AUTHORITY {
            trusted()
        } else {
            signed_by_a_stranger()
        };
        Ok(provenance(OF_THE_INDEX, (BUILDER, SOURCE), standing))
    }
}

/// [`APP`] holds the index, which lists every image, unless `holds_none`.
struct Listing {
    holds_none: bool,
}

impl ListingIndexes for Listing {
    async fn listing(
        &self,
        asked: &[(String, String)],
    ) -> Result<Vec<Vec<Digest>>, PlacementsError> {
        let listing = |repository: &str| {
            if repository == APP && !self.holds_none {
                vec![index()]
            } else {
                Vec::new()
            }
        };
        Ok(asked
            .iter()
            .map(|(repository, _)| listing(repository))
            .collect())
    }

    async fn listed_by(&self, _: &Digest) -> Result<Vec<Digest>, PlacementsError> {
        Ok(vec![image()])
    }
}

/// Nothing is attached, the index's upstream still to be asked where it says so.
struct Attachments {
    is_index_to_ask: bool,
}

impl ArtefactAttachments for Attachments {
    async fn attached_to(&self, _: &Digest) -> Result<Vec<Digest>, PlacementsError> {
        Ok(Vec::new())
    }

    async fn referring_to(&self, _: &Digest) -> Result<Vec<Digest>, PlacementsError> {
        Ok(Vec::new())
    }

    async fn are_to_ask(&self, asked: &Digest, _: Uuid) -> Result<bool, PlacementsError> {
        Ok(self.is_index_to_ask && *asked == index())
    }
}

struct AllRead;

impl AttachmentsReading for AllRead {
    async fn is_any_unread(&self, _: &[Digest]) -> Result<bool, ReadModelError> {
        Ok(false)
    }
}

fn index() -> Digest {
    INDEX.parse().expect("a well-formed digest")
}

fn image() -> Digest {
    format!("sha256:{}", "aa".repeat(32))
        .parse()
        .expect("a well-formed digest")
}

fn standing(
    holds_none: bool,
    is_index_to_ask: bool,
) -> StandingEvidence<
    AttestedOnTheIndex,
    AttestedOnTheIndex,
    Listing,
    Attachments,
    AllRead,
    SupplyRead,
> {
    StandingEvidence {
        signatures: AttestedOnTheIndex,
        provenances: AttestedOnTheIndex,
        indexes: Listing { holds_none },
        attachments: Attachments { is_index_to_ask },
        reading: AllRead,
        supply: SupplyRead,
    }
}

fn read_of_the_index(evidence: Evidence) -> Vec<(String, ProvenanceRead)> {
    evidence
        .index_provenances
        .into_iter()
        .map(|listing| (listing.index, listing.provenance))
        .collect()
}

#[tokio::test]
async fn an_index_s_provenance_is_read_under_the_trust_judging_the_artefact() {
    let another = Uuid::from_u128(8);

    let evidence = standing(false, false).of(&image(), APP, another).await;

    let stranger = provenance(OF_THE_INDEX, (BUILDER, SOURCE), signed_by_a_stranger());
    assert_eq!(
        read_of_the_index(evidence.expect("the provenances are readable")),
        vec![(INDEX.to_owned(), stranger)]
    );
}

#[tokio::test]
async fn the_provenance_of_an_index_another_repository_holds_is_not_read() {
    let evidence = standing(false, false)
        .of(&image(), "team/other", AUTHORITY)
        .await;

    assert_eq!(
        read_of_the_index(evidence.expect("the provenances are readable")),
        vec![]
    );
}

#[tokio::test]
async fn the_provenance_of_an_index_arriving_with_the_artefact_is_read() {
    let evidence = standing(true, false)
        .of_arriving(&image(), APP, AUTHORITY, &index())
        .await;

    let vouched = provenance(OF_THE_INDEX, (BUILDER, SOURCE), trusted());
    assert_eq!(
        read_of_the_index(evidence.expect("the provenances are readable")),
        vec![(INDEX.to_owned(), vouched)]
    );
}

#[tokio::test]
async fn an_artefact_is_not_said_without_provenance_while_a_listing_index_was_not_asked() {
    let evidence = standing(false, true).of(&image(), APP, AUTHORITY).await;

    assert_eq!(
        evidence.expect("the provenances are readable").provenance,
        ProvenanceRead::UpstreamNotAsked
    );
}
