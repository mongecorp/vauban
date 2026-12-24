//! Whether a waiver in force suppresses an advisory's findings as repositories hold them, by the
//! same rule judging applies.

use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use vauban_identity_contract::PrincipalId;
use vauban_intel::contract::{AdvisoryRecords, FindingsUnavailable, NamedRecord};
use vauban_policy::application::LiveWaivers;
use vauban_policy::application::port::{Waivers, WaiversError};
use vauban_policy::domain::{Waiver, WaiverRequest, WaiverScope};
use vauban_policy_contract::{HeldFinding, WaiversInForce};

const NOW: OffsetDateTime = datetime!(2026-12-10 12:00 UTC);
const ADVISORY: &str = "CVE-2026-1234";
const AUTHORITY: Uuid = Uuid::from_u128(42);
const OPENSSL: &str = "pkg:deb/debian/openssl@3.0.9-1?distro=debian-12";

fn waiver(advisory: &str, scope: WaiverScope) -> Waiver {
    Waiver::grant(
        WaiverRequest {
            advisory: advisory.to_owned(),
            scope,
            authority: AUTHORITY,
            justification: "Not reachable: the service never parses certificates".to_owned(),
            expires_at: NOW + Duration::days(30),
        },
        NOW - Duration::days(1),
    )
    .expect("a justified waiver within the cap")
}

fn held(digest: &str, authority: Uuid) -> HeldFinding {
    HeldFinding {
        digest: digest.to_owned(),
        repository: "released/app".to_owned(),
        authority,
        component: OPENSSL.to_owned(),
    }
}

/// The waivers in force, whatever the moment asked.
struct Live(Vec<Waiver>);

impl Waivers for Live {
    async fn current_version(&self) -> Result<i64, WaiversError> {
        unreachable!("coverage reads the waivers in force only")
    }

    async fn keep(&self, _: &Waiver, _: PrincipalId) -> Result<i64, WaiversError> {
        unreachable!("reading coverage grants no waiver")
    }

    async fn revoke(
        &self,
        _: Uuid,
        _: PrincipalId,
        _: OffsetDateTime,
    ) -> Result<i64, WaiversError> {
        unreachable!("reading coverage revokes no waiver")
    }

    async fn current(&self, _: OffsetDateTime) -> Result<(i64, Vec<Waiver>), WaiversError> {
        unreachable!("coverage reads the waivers in force only")
    }

    async fn live(&self, _: OffsetDateTime) -> Result<Vec<Waiver>, WaiversError> {
        Ok(self.0.clone())
    }

    async fn lapse(&self, _: OffsetDateTime) -> Result<Vec<Waiver>, WaiversError> {
        unreachable!("reading coverage lapses no waiver")
    }

    async fn expiring_within(
        &self,
        _: OffsetDateTime,
        _: Duration,
    ) -> Result<Vec<Waiver>, WaiversError> {
        unreachable!("reading coverage surfaces no waiver")
    }
}

/// What the feeds keep under the ids found.
struct Feeds;

impl AdvisoryRecords for Feeds {
    async fn named(&self, _: &str) -> Result<Vec<NamedRecord>, FindingsUnavailable> {
        unreachable!("reading coverage grants no waiver")
    }

    async fn recorded(&self, ids: &[String]) -> Result<Vec<NamedRecord>, FindingsUnavailable> {
        let coming_from_it = NamedRecord {
            id: "ALPINE-CVE-2026-1234".to_owned(),
            aliases: Vec::new(),
            upstream: vec![ADVISORY.to_owned()],
        };
        Ok(vec![coming_from_it]
            .into_iter()
            .filter(|record| ids.contains(&record.id))
            .collect())
    }
}

async fn covering(live: Vec<Waiver>, advisory: &str, asked: &[HeldFinding]) -> Vec<bool> {
    LiveWaivers::new(Live(live), Feeds)
        .covering(advisory, asked, NOW)
        .await
        .expect("the waivers in force are readable")
}

#[tokio::test]
async fn covers_the_finding_of_the_artefact_a_waiver_in_force_names() {
    let live = vec![waiver(
        ADVISORY,
        WaiverScope::Artefact {
            artefact: "sha256:aaaa".to_owned(),
        },
    )];

    let covered = covering(
        live,
        ADVISORY,
        &[
            held("sha256:aaaa", AUTHORITY),
            held("sha256:bbbb", AUTHORITY),
        ],
    )
    .await;

    assert_eq!(covered, vec![true, false]);
}

#[tokio::test]
async fn covers_nothing_held_under_another_authority() {
    let live = vec![waiver(
        ADVISORY,
        WaiverScope::Component {
            component: OPENSSL.to_owned(),
        },
    )];

    let covered = covering(live, ADVISORY, &[held("sha256:aaaa", Uuid::from_u128(7))]).await;

    assert_eq!(covered, vec![false]);
}

#[tokio::test]
async fn covers_nothing_of_another_advisory() {
    let live = vec![waiver(
        ADVISORY,
        WaiverScope::Component {
            component: OPENSSL.to_owned(),
        },
    )];

    let covered = covering(live, "CVE-2026-9999", &[held("sha256:aaaa", AUTHORITY)]).await;

    assert_eq!(covered, vec![false]);
}

#[tokio::test]
async fn a_component_waiver_covers_that_component_in_every_artefact_under_its_authority() {
    let live = vec![waiver(
        ADVISORY,
        WaiverScope::Component {
            component: OPENSSL.to_owned(),
        },
    )];

    let covered = covering(
        live,
        ADVISORY,
        &[
            held("sha256:aaaa", AUTHORITY),
            held("sha256:bbbb", AUTHORITY),
        ],
    )
    .await;

    assert_eq!(covered, vec![true, true]);
}

#[tokio::test]
async fn covers_a_finding_whose_advisory_comes_from_the_cve_waived() {
    let live = vec![waiver(
        ADVISORY,
        WaiverScope::Component {
            component: OPENSSL.to_owned(),
        },
    )];

    let covered = covering(
        live,
        "ALPINE-CVE-2026-1234",
        &[held("sha256:aaaa", AUTHORITY)],
    )
    .await;

    assert_eq!(covered, vec![true]);
}
