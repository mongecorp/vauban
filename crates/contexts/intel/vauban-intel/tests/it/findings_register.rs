//! The findings register: each advisory with the released holdings it affects, and how many of
//! those a waiver in force suppresses.

use time::OffsetDateTime;
use time::macros::datetime;
use uuid::Uuid;
use vauban_identity_contract::{Caller, PrincipalId};
use vauban_intel::application::port::{
    AffectedComponent, FeedsAccessError, FindingsAccess, FindingsRegister, FoundAdvisory,
    RegisterCursor,
};
use vauban_intel::application::{FindingsRegisterError, findings_register};
use vauban_intel::contract::{AdvisorySetUnavailable, CurrentAdvisorySet, FindingsUnavailable};
use vauban_policy_contract::{HeldFinding, WaiversInForce, WaiversInForceUnavailable};
use vauban_registry::contract::{ArtefactHoldings, Holding, HoldingsError};
use vauban_storage::contract::Digest;

const NOW: OffsetDateTime = datetime!(2026-12-10 12:00 UTC);
const ADVISORY: &str = "CVE-2026-1234";
const AUTHORITY: Uuid = Uuid::from_u128(42);
const APP: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BASE: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const OPENSSL: &str = "pkg:deb/debian/openssl@3.0.9-1?distro=debian-12";
const ZLIB: &str = "pkg:deb/debian/zlib@1.2.13?distro=debian-12";

fn found(advisory: &str, affected: u64) -> FoundAdvisory {
    FoundAdvisory {
        feed: "OSV".to_owned(),
        advisory: advisory.to_owned(),
        severity: Some("HIGH".to_owned()),
        is_fix_available: true,
        affected,
    }
}

fn affecting(digest: &str, component: &str) -> AffectedComponent {
    AffectedComponent {
        digest: digest.to_owned(),
        component: component.to_owned(),
    }
}

fn holding(digest: &str, repository: &str, is_released: bool) -> Holding {
    Holding {
        digest: digest.parse::<Digest>().expect("a sha256 digest"),
        repository: repository.to_owned(),
        authority: AUTHORITY,
        is_released,
        pushed_at: NOW,
    }
}

/// The advisories found, and the components each affects.
struct Found {
    advisories: Vec<FoundAdvisory>,
    affected: Vec<AffectedComponent>,
}

impl FindingsRegister for Found {
    async fn page(
        &self,
        _: Option<&RegisterCursor>,
        limit: usize,
    ) -> Result<Vec<FoundAdvisory>, FindingsUnavailable> {
        Ok(self.advisories.iter().take(limit).cloned().collect())
    }

    async fn affected(
        &self,
        _: &str,
        _: &str,
    ) -> Result<Vec<AffectedComponent>, FindingsUnavailable> {
        Ok(self.affected.clone())
    }
}

struct Held(Vec<Holding>);

impl ArtefactHoldings for Held {
    async fn held(&self, digests: &[Digest]) -> Result<Vec<Holding>, HoldingsError> {
        Ok(self
            .0
            .iter()
            .filter(|holding| digests.contains(&holding.digest))
            .cloned()
            .collect())
    }
}

/// Suppresses the components it names, in the repository it names.
struct Waived(Vec<(&'static str, &'static str)>);

impl WaiversInForce for Waived {
    async fn covering(
        &self,
        _: &str,
        held: &[HeldFinding],
        _: OffsetDateTime,
    ) -> Result<Vec<bool>, WaiversInForceUnavailable> {
        Ok(held
            .iter()
            .map(|finding| {
                self.0
                    .contains(&(finding.repository.as_str(), finding.component.as_str()))
            })
            .collect())
    }
}

/// Whether the caller administers the install.
struct Administering(bool);

impl FindingsAccess for Administering {
    async fn may_read(&self, _: &Caller) -> Result<bool, FeedsAccessError> {
        Ok(self.0)
    }
}

const ADVISORY_SET: i64 = 12;
const REFRESHED_AT: OffsetDateTime = datetime!(2026-12-10 11:46 UTC);

/// The advisory set the register is judged against, and when its feeds were last refreshed.
struct Sets;

impl CurrentAdvisorySet for Sets {
    async fn version(&self) -> Result<i64, AdvisorySetUnavailable> {
        Ok(ADVISORY_SET)
    }

    async fn refreshed_at(&self) -> Result<Option<OffsetDateTime>, AdvisorySetUnavailable> {
        Ok(Some(REFRESHED_AT))
    }
}

fn someone() -> Caller {
    Caller::unscoped(PrincipalId::from_uuid(Uuid::from_u128(7)))
}

async fn page(
    found: Found,
    held: Held,
    waived: Waived,
    limit: usize,
) -> vauban_intel::application::RegisterPage {
    findings_register(
        &Administering(true),
        &found,
        &held,
        &waived,
        &Sets,
        &someone(),
        None,
        limit,
        NOW,
    )
    .await
    .expect("the register is readable")
}

#[tokio::test]
async fn refuses_whoever_does_not_administer_the_install() {
    let found = Found {
        advisories: vec![found(ADVISORY, 1)],
        affected: vec![],
    };

    let refused = findings_register(
        &Administering(false),
        &found,
        &Held(vec![]),
        &Waived(vec![]),
        &Sets,
        &someone(),
        None,
        50,
        NOW,
    )
    .await;

    assert!(matches!(
        refused,
        Err(FindingsRegisterError::NotAdministrator)
    ));
}

#[tokio::test]
async fn counts_the_holdings_in_repositories_declared_immutable_as_released() {
    let found = Found {
        advisories: vec![found(ADVISORY, 2)],
        affected: vec![affecting(APP, OPENSSL), affecting(BASE, OPENSSL)],
    };
    let held = Held(vec![
        holding(APP, "released/app", true),
        holding(APP, "team/app", false),
        holding(BASE, "released/base", true),
    ]);

    let page = page(found, held, Waived(vec![]), 50).await;

    assert_eq!(page.advisories[0].released, 2);
}

#[tokio::test]
async fn counts_a_released_holding_waived_once_every_finding_of_the_advisory_in_it_is_suppressed() {
    let found = Found {
        advisories: vec![found(ADVISORY, 2)],
        affected: vec![
            affecting(APP, OPENSSL),
            affecting(BASE, OPENSSL),
            affecting(BASE, ZLIB),
        ],
    };
    let held = Held(vec![
        holding(APP, "released/app", true),
        holding(BASE, "released/base", true),
    ]);
    let waived = Waived(vec![("released/app", OPENSSL), ("released/base", OPENSSL)]);

    let page = page(found, held, waived, 50).await;

    assert_eq!(
        (page.advisories[0].released, page.advisories[0].waived),
        (2, 1)
    );
}

#[tokio::test]
async fn leads_to_the_next_page_after_a_full_one() {
    let found = Found {
        advisories: vec![found(ADVISORY, 3), found("CVE-2026-5678", 1)],
        affected: vec![],
    };

    let page = page(found, Held(vec![]), Waived(vec![]), 1).await;

    assert_eq!(
        page.next,
        Some(RegisterCursor {
            affected: 3,
            feed: "OSV".to_owned(),
            advisory: ADVISORY.to_owned(),
        })
    );
}

#[tokio::test]
async fn leads_nowhere_after_the_last_page() {
    let found = Found {
        advisories: vec![found(ADVISORY, 3)],
        affected: vec![],
    };

    let page = page(found, Held(vec![]), Waived(vec![]), 50).await;

    assert_eq!(page.next, None);
}

#[tokio::test]
async fn names_the_advisory_set_a_page_is_judged_against() {
    let found = Found {
        advisories: vec![found(ADVISORY, 1)],
        affected: vec![affecting(APP, OPENSSL)],
    };

    let page = page(found, Held(vec![]), Waived(vec![]), 50).await;

    assert_eq!(
        (page.advisory_set, page.refreshed_at),
        (ADVISORY_SET, Some(REFRESHED_AT))
    );
}
