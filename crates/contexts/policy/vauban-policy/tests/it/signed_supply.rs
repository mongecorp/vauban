//! Which SBOM supplied for an artefact Vauban could not read stands in for its composition: the
//! first recorded that its repository trusts the signer of and that names a component Vauban
//! compares, with the findings its claims hold.

use std::collections::HashMap;

use uuid::Uuid;
use vauban_composition::contract::{
    CompositionSource, ReadModelError, SuppliedSbom, SuppliedSboms,
};
use vauban_intel::contract::{
    ClaimedFindings, FindingsOfClaims, FindingsUnavailable, PublishedFinding, Scoring,
};
use vauban_policy::application::TrustedSupply;
use vauban_policy::application::port::{Claiming, SignedSupply, StandIn};
use vauban_policy::domain::{SuppliedComposition, SupplySigner};
use vauban_provenance::contract::{
    HeldUnder, ReadModelError as ProvenanceUnreadable, SignatureShortfall, SignatureStanding,
    SignatureStandings, StandingUnderTrust,
};
use vauban_storage::contract::Digest;

const AUTHORITY: Uuid = Uuid::from_u128(42);
const FIRST: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const SECOND: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const ZLIB: &str = "pkg:deb/debian/zlib1g@1.3?distro=debian-12";
const OPENSSL: &str = "pkg:deb/debian/libssl3@3.0.11?distro=debian-12";
const GO_MODULE: &str = "pkg:golang/example.com/module@v1.0.0";
const RELEASE: &str =
    "https://github.com/example/app/.github/workflows/release.yml@refs/heads/main";
const GITHUB: &str = "https://token.actions.githubusercontent.com";

fn image() -> Digest {
    format!("sha256:{}", "ab".repeat(32))
        .parse()
        .expect("a well-formed digest")
}

fn sbom(digest: &str, claimed: &[&str]) -> SuppliedSbom {
    SuppliedSbom {
        sbom_digest: digest.to_owned(),
        supplier: "publisher".to_owned(),
        claimed: claimed.iter().map(|purl| (*purl).to_owned()).collect(),
        divergence: None,
    }
}

/// The SBOMs supplied for the image, in the order they were recorded.
struct Supplied(Vec<SuppliedSbom>);

impl SuppliedSboms for Supplied {
    async fn supplied(&self, _: &str) -> Result<Vec<SuppliedSbom>, ReadModelError> {
        Ok(self.0.clone())
    }

    async fn source(&self, _: &str) -> Result<Option<CompositionSource>, ReadModelError> {
        Ok(None)
    }
}

/// How each SBOM's signatures stand, under the trust of the authority asked for.
struct Standings(HashMap<(String, Uuid), SignatureStanding>);

impl Standings {
    fn of(standings: &[(&str, SignatureStanding)]) -> Self {
        Self(
            standings
                .iter()
                .map(|(sbom, standing)| (((*sbom).to_owned(), AUTHORITY), standing.clone()))
                .collect(),
        )
    }
}

impl SignatureStandings for Standings {
    async fn standing(&self, held: &HeldUnder) -> Result<StandingUnderTrust, ProvenanceUnreadable> {
        let standing = self
            .0
            .get(&(held.artefact.clone(), held.authority))
            .cloned()
            .unwrap_or(SignatureStanding::Untrusted(SignatureShortfall::Unsigned));
        Ok(StandingUnderTrust {
            standing,
            trusted_by: None,
        })
    }
}

/// Finds `ZLIB` affected in advisory set 7, and compares no Go module.
struct Claims;

impl ClaimedFindings for Claims {
    async fn findings_claimed(
        &self,
        purls: &[String],
    ) -> Result<FindingsOfClaims, FindingsUnavailable> {
        Ok(FindingsOfClaims {
            advisory_set: 7,
            findings: purls
                .iter()
                .filter(|purl| *purl == ZLIB)
                .map(|purl| PublishedFinding {
                    advisory: "CVE-2026-1234".to_owned(),
                    feed: "Debian".to_owned(),
                    component: purl.clone(),
                    path: String::new(),
                    severity: Some("HIGH".to_owned()),
                    scoring: Scoring::NotScoredYet,
                    fixed_version: None,
                    is_version_compared: true,
                    is_informational: false,
                })
                .collect(),
            uncompared: purls
                .iter()
                .filter(|purl| !purl.starts_with("pkg:deb/"))
                .cloned()
                .collect(),
        })
    }
}

fn trusted_signer() -> SignatureStanding {
    SignatureStanding::Trusted {
        identity: RELEASE.to_owned(),
        issuer: GITHUB.to_owned(),
        is_promised_only: false,
    }
}

async fn stand_in(supplied: Vec<SuppliedSbom>, standings: Standings) -> Option<StandIn> {
    stand_in_claiming(Claiming::SomethingCompared, supplied, standings).await
}

async fn stand_in_claiming(
    claiming: Claiming,
    supplied: Vec<SuppliedSbom>,
    standings: Standings,
) -> Option<StandIn> {
    TrustedSupply {
        supplied: Supplied(supplied),
        standings,
        claims: Claims,
    }
    .stand_in(&image(), AUTHORITY, claiming)
    .await
    .expect("the supply is readable")
}

fn supplied_of(stand_in: Option<StandIn>) -> Option<SuppliedComposition> {
    stand_in.map(|stand_in| stand_in.supplied)
}

#[tokio::test]
async fn an_sbom_signed_by_a_signer_the_repository_trusts_stands_in() {
    let stand_in = stand_in(
        vec![sbom(FIRST, &[ZLIB, OPENSSL])],
        Standings::of(&[(FIRST, trusted_signer())]),
    )
    .await;
    assert_eq!(
        supplied_of(stand_in),
        Some(SuppliedComposition {
            sbom: FIRST.to_owned(),
            signer: SupplySigner::Identity {
                identity: RELEASE.to_owned(),
                issuer: GITHUB.to_owned(),
            },
            components: 2,
            uncompared: 0,
        })
    );
}

#[tokio::test]
async fn an_unsigned_sbom_stands_in_for_nothing() {
    let stand_in = stand_in(vec![sbom(FIRST, &[ZLIB])], Standings::of(&[])).await;
    assert_eq!(supplied_of(stand_in), None);
}

#[tokio::test]
async fn an_sbom_signed_by_a_signer_the_repository_does_not_trust_stands_in_for_nothing() {
    let untrusted = SignatureStanding::Untrusted(SignatureShortfall::SignedByUntrusted {
        identity: RELEASE.to_owned(),
        issuer: Some(GITHUB.to_owned()),
    });
    let stand_in = stand_in(
        vec![sbom(FIRST, &[ZLIB])],
        Standings::of(&[(FIRST, untrusted)]),
    )
    .await;
    assert_eq!(supplied_of(stand_in), None);
}

#[tokio::test]
async fn an_sbom_naming_no_component_stands_in_for_nothing() {
    let stand_in = stand_in(
        vec![sbom(FIRST, &[])],
        Standings::of(&[(FIRST, trusted_signer())]),
    )
    .await;
    assert_eq!(supplied_of(stand_in), None);
}

#[tokio::test]
async fn an_sbom_naming_no_component_vauban_compares_stands_in_for_nothing() {
    let stand_in = stand_in(
        vec![sbom(FIRST, &[GO_MODULE])],
        Standings::of(&[(FIRST, trusted_signer())]),
    )
    .await;
    assert_eq!(supplied_of(stand_in), None);
}

#[tokio::test]
async fn the_first_sbom_recorded_that_stands_in_is_the_one_judged_on() {
    let stand_in = stand_in(
        vec![sbom(FIRST, &[ZLIB]), sbom(SECOND, &[OPENSSL])],
        Standings::of(&[(FIRST, trusted_signer()), (SECOND, trusted_signer())]),
    )
    .await;
    assert_eq!(
        supplied_of(stand_in).map(|supplied| supplied.sbom),
        Some(FIRST.to_owned())
    );
}

#[tokio::test]
async fn an_sbom_recorded_first_but_not_trusted_leaves_the_next_trusted_one_to_stand_in() {
    let stand_in = stand_in(
        vec![sbom(FIRST, &[ZLIB]), sbom(SECOND, &[OPENSSL])],
        Standings::of(&[(SECOND, trusted_signer())]),
    )
    .await;
    assert_eq!(
        supplied_of(stand_in).map(|supplied| supplied.sbom),
        Some(SECOND.to_owned())
    );
}

#[tokio::test]
async fn counts_the_components_an_sbom_names_that_were_compared_with_no_advisory() {
    let stand_in = stand_in(
        vec![sbom(FIRST, &[ZLIB, OPENSSL, GO_MODULE])],
        Standings::of(&[(FIRST, trusted_signer())]),
    )
    .await;
    assert_eq!(
        supplied_of(stand_in).map(|supplied| (supplied.components, supplied.uncompared)),
        Some((3, 1))
    );
}

#[tokio::test]
async fn names_an_sbom_signed_with_a_trusted_key_by_the_key_s_fingerprint() {
    let key = SignatureStanding::TrustedKey {
        fingerprint: "SHA256:abcdef".to_owned(),
    };
    let stand_in = stand_in(vec![sbom(FIRST, &[ZLIB])], Standings::of(&[(FIRST, key)])).await;
    assert_eq!(
        supplied_of(stand_in).map(|supplied| supplied.signer),
        Some(SupplySigner::Key {
            fingerprint: "SHA256:abcdef".to_owned(),
        })
    );
}

#[tokio::test]
async fn holds_the_findings_its_claims_hold_in_the_advisory_set_they_were_read_in() {
    let stand_in = stand_in(
        vec![sbom(FIRST, &[ZLIB, OPENSSL])],
        Standings::of(&[(FIRST, trusted_signer())]),
    )
    .await
    .expect("a trusted SBOM stands in");
    assert_eq!(
        (
            stand_in.advisory_set,
            stand_in
                .findings
                .iter()
                .map(|finding| finding.component.as_str())
                .collect::<Vec<_>>()
        ),
        (7, vec![ZLIB])
    );
}

const CHART: &str = "pkg:helm/app@1.0.0";
const DEPLOYED: &str = "pkg:oci/app@sha256%3Aabab?repository_url=registry.example/app";

/// What a trusted SBOM claiming `claimed` holds for an artefact of a type nothing composes.
async fn inside(claimed: &[&str]) -> Option<SuppliedComposition> {
    let trusted = Standings::of(&[(FIRST, trusted_signer())]);
    let supplied = vec![sbom(FIRST, claimed)];
    supplied_of(stand_in_claiming(Claiming::SomethingInside, supplied, trusted).await)
}

#[tokio::test]
async fn an_sbom_of_a_chart_stands_in_though_nothing_it_names_is_compared() {
    let supplied = inside(&[CHART, GO_MODULE]).await;
    assert!(supplied.is_some());
}

#[tokio::test]
async fn an_sbom_of_a_chart_naming_only_the_images_it_deploys_stands_in() {
    assert!(inside(&[DEPLOYED]).await.is_some());
}

#[tokio::test]
async fn an_sbom_of_a_chart_naming_no_component_stands_in_for_nothing() {
    assert_eq!(inside(&[]).await, None);
}

#[tokio::test]
async fn an_sbom_naming_only_the_chart_itself_stands_in_for_nothing() {
    assert_eq!(inside(&[CHART]).await, None);
}

#[tokio::test]
async fn an_untrusted_sbom_of_a_chart_stands_in_for_nothing() {
    let supplied = vec![sbom(FIRST, &[CHART, GO_MODULE])];
    let stand_in = stand_in_claiming(Claiming::SomethingInside, supplied, Standings::of(&[])).await;
    assert_eq!(supplied_of(stand_in), None);
}
