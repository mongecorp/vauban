//! The findings register: each advisory with the holdings it reaches, the released among them,
//! and how many of those a waiver in force suppresses, across the install for whoever administers
//! it and across the repositories they may read for anyone else.

use std::collections::HashSet;
use std::sync::Mutex;

use time::OffsetDateTime;
use time::macros::datetime;
use uuid::Uuid;
use vauban_identity_contract::{Caller, PrincipalId};
use vauban_intel::application::port::{
    AffectedComponent, FeedsAccessError, FeedsNoLongerSynced, FindingsAccess, FindingsRegister,
    FoundAdvisory, RegisterCursor, RegisterFilter, RegisterScope, RegisterTotal,
};
use vauban_intel::application::{findings_register, register_total};
use vauban_intel::contract::{
    AdvisorySetUnavailable, CurrentAdvisorySet, FindingsUnavailable, Scoring,
};
use vauban_policy_contract::{HeldFinding, WaiversInForce, WaiversInForceUnavailable};
use vauban_registry::contract::{
    ArtefactHoldings, Holding, HoldingsError, ReadableAuthorities, ReadableAuthoritiesUnavailable,
};
use vauban_storage::contract::Digest;

const NOW: OffsetDateTime = datetime!(2026-12-10 12:00 UTC);
const ADVISORY: &str = "CVE-2026-1234";
const AUTHORITY: Uuid = Uuid::from_u128(42);
const ELSEWHERE: Uuid = Uuid::from_u128(43);
const APP: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BASE: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const OPENSSL: &str = "pkg:deb/debian/openssl@3.0.9-1?distro=debian-12";
const ZLIB: &str = "pkg:deb/debian/zlib@1.2.13?distro=debian-12";

fn found(advisory: &str, released: u64) -> FoundAdvisory {
    FoundAdvisory {
        feed: "OSV".to_owned(),
        advisory: advisory.to_owned(),
        severity: Some("HIGH".to_owned()),
        is_fix_available: true,
        affected: released + 1,
        released,
        first_found_in: None,
        scoring: Scoring::NotScoredYet,
    }
}

fn affecting(digest: &str, component: &str) -> AffectedComponent {
    AffectedComponent {
        digest: digest.to_owned(),
        component: component.to_owned(),
    }
}

fn holding(digest: &str, repository: &str, authority: Uuid) -> Holding {
    Holding {
        digest: digest.parse::<Digest>().expect("a sha256 digest"),
        repository: repository.to_owned(),
        authority,
        is_released: true,
        aged_from: NOW,
    }
}

/// The advisories found, and the components each affects; remembers the scope each page was read
/// in.
#[derive(Default)]
struct Found {
    advisories: Vec<FoundAdvisory>,
    affected: Vec<AffectedComponent>,
    scopes: Mutex<Vec<RegisterScope>>,
}

impl FindingsRegister for Found {
    async fn page(
        &self,
        scope: &RegisterScope,
        _: &RegisterFilter,
        _: Option<&RegisterCursor>,
        limit: usize,
    ) -> Result<Vec<FoundAdvisory>, FindingsUnavailable> {
        self.scopes.lock().unwrap().push(scope.clone());
        Ok(self.advisories.iter().take(limit).cloned().collect())
    }

    async fn severities(&self, _: &RegisterScope) -> Result<Vec<String>, FindingsUnavailable> {
        Ok(Vec::new())
    }

    async fn total(
        &self,
        _: &RegisterScope,
        _: &RegisterFilter,
    ) -> Result<RegisterTotal, FindingsUnavailable> {
        Ok(RegisterTotal {
            advisories: self.advisories.len() as u64,
            holdings: 1,
        })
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

/// The authorities whose repositories the caller may read.
struct Readable(Vec<Uuid>);

impl ReadableAuthorities for Readable {
    async fn readable(&self, _: &Caller) -> Result<Vec<Uuid>, ReadableAuthoritiesUnavailable> {
        Ok(self.0.clone())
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

/// Every feed is synced but one, named as the test says.
struct NoLongerSynced(&'static str);

impl FeedsNoLongerSynced for NoLongerSynced {
    async fn no_longer_synced(&self) -> Result<HashSet<String>, FindingsUnavailable> {
        Ok(HashSet::from([self.0.to_owned()]))
    }
}

fn someone() -> Caller {
    Caller::unscoped(PrincipalId::from_uuid(Uuid::from_u128(7)))
}

async fn page(
    access: (Administering, Readable),
    found: &Found,
    held: Held,
    waived: Waived,
    limit: usize,
) -> vauban_intel::application::RegisterPage {
    findings_register(
        &access.0,
        &access.1,
        found,
        &held,
        &waived,
        &Sets,
        &NoLongerSynced("Alpine"),
        &someone(),
        &RegisterFilter::default(),
        None,
        limit,
        NOW,
    )
    .await
    .expect("the register is readable")
}

fn administering() -> (Administering, Readable) {
    (Administering(true), Readable(Vec::new()))
}

fn reading(authorities: &[Uuid]) -> (Administering, Readable) {
    (Administering(false), Readable(authorities.to_vec()))
}

#[tokio::test]
async fn an_administrator_reads_what_advisories_reach_across_the_install() {
    let found = Found {
        advisories: vec![found(ADVISORY, 1)],
        ..Found::default()
    };

    page(administering(), &found, Held(vec![]), Waived(vec![]), 50).await;

    assert_eq!(*found.scopes.lock().unwrap(), [RegisterScope::Install]);
}

#[tokio::test]
async fn anyone_else_reads_what_advisories_reach_in_the_repositories_they_may_read() {
    let found = Found {
        advisories: vec![found(ADVISORY, 1)],
        ..Found::default()
    };

    page(
        reading(&[AUTHORITY]),
        &found,
        Held(vec![]),
        Waived(vec![]),
        50,
    )
    .await;

    assert_eq!(
        *found.scopes.lock().unwrap(),
        [RegisterScope::Authorities(vec![AUTHORITY])]
    );
}

#[tokio::test]
async fn whoever_may_read_no_repository_reads_an_empty_register() {
    let found = Found {
        advisories: vec![found(ADVISORY, 1)],
        ..Found::default()
    };

    let page = page(reading(&[]), &found, Held(vec![]), Waived(vec![]), 50).await;

    assert_eq!((page.advisories, page.next), (vec![], None));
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
        ..Found::default()
    };
    let held = Held(vec![
        holding(APP, "released/app", AUTHORITY),
        holding(BASE, "released/base", AUTHORITY),
    ]);
    let waived = Waived(vec![("released/app", OPENSSL), ("released/base", OPENSSL)]);

    let page = page(administering(), &found, held, waived, 50).await;

    assert_eq!(page.advisories[0].waived, 1);
}

#[tokio::test]
async fn counts_waived_only_the_holdings_in_repositories_the_reader_may_read() {
    let found = Found {
        advisories: vec![found(ADVISORY, 1)],
        affected: vec![affecting(APP, OPENSSL)],
        ..Found::default()
    };
    let held = Held(vec![
        holding(APP, "released/app", AUTHORITY),
        holding(APP, "elsewhere/app", ELSEWHERE),
    ]);
    let waived = Waived(vec![("released/app", OPENSSL), ("elsewhere/app", OPENSSL)]);

    let page = page(reading(&[AUTHORITY]), &found, held, waived, 50).await;

    assert_eq!(page.advisories[0].waived, 1);
}

#[tokio::test]
async fn leads_to_the_next_page_after_a_full_one() {
    let found = Found {
        advisories: vec![found(ADVISORY, 3), found("CVE-2026-5678", 1)],
        ..Found::default()
    };

    let page = page(administering(), &found, Held(vec![]), Waived(vec![]), 1).await;

    assert_eq!(
        page.next,
        Some(RegisterCursor {
            released: 3,
            affected: 4,
            feed: "OSV".to_owned(),
            advisory: ADVISORY.to_owned(),
        })
    );
}

#[tokio::test]
async fn leads_nowhere_after_the_last_page() {
    let found = Found {
        advisories: vec![found(ADVISORY, 3)],
        ..Found::default()
    };

    let page = page(administering(), &found, Held(vec![]), Waived(vec![]), 50).await;

    assert_eq!(page.next, None);
}

#[tokio::test]
async fn names_the_advisory_set_a_page_is_judged_against() {
    let found = Found {
        advisories: vec![found(ADVISORY, 1)],
        affected: vec![affecting(APP, OPENSSL)],
        ..Found::default()
    };

    let page = page(administering(), &found, Held(vec![]), Waived(vec![]), 50).await;

    assert_eq!(
        (page.advisory_set, page.refreshed_at),
        (ADVISORY_SET, Some(REFRESHED_AT))
    );
}

#[tokio::test]
async fn whoever_may_read_no_repository_reads_a_register_counting_nothing() {
    let found = Found {
        advisories: vec![found(ADVISORY, 1)],
        ..Found::default()
    };
    let (access, readable) = reading(&[]);

    let total = register_total(
        &access,
        &readable,
        &found,
        &someone(),
        &RegisterFilter::default(),
    )
    .await
    .expect("the register is counted");

    assert_eq!(total, RegisterTotal::default());
}
