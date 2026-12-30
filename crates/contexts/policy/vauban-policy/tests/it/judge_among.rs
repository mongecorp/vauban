//! A page of holdings judged at once: each reaches the verdict it would alone, from inputs read
//! once for the page.

use std::collections::HashMap;
use std::sync::Mutex;
use vauban_intel::contract::Scoring;
use vauban_provenance::contract::{SignatureShortfall, SignatureStanding};

use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use vauban_composition::contract::{
    ArtefactCompositions, AwaitedCompositions, CompositionQuality, Occurrence, PartialReason,
    ReadModelError, Uncomposed,
};
use vauban_identity_contract::PrincipalId;
use vauban_intel::contract::{
    AdvisoryRecords, AdvisorySetUnavailable, ArtefactFindings, CurrentAdvisorySet,
    FindingsUnavailable, Matching, NamedRecord, PublishedFinding,
};
use vauban_policy::application::port::{
    Evidence, InheritedPolicies, JudgeArtefact, KeptVerdict, PoliciesError, ProvenanceEvidence,
    ProvenanceEvidenceError, VerdictCache, VerdictCacheError, VerdictKeys, VerdictKeysError,
    Waivers, WaiversError,
};
use vauban_policy::application::{ArtefactJudging, JUDGED_AT_ONCE};
use vauban_policy::domain::{
    AuthoredRule, DenialRef, InheritedPolicy, Policy, Rule, Severity, UnevaluableReason, Verdict,
    VerdictKey, Waiver, WaiverRequest, WaiverScope,
};
use vauban_policy::infrastructure::NothingSupplied;
use vauban_provenance::contract::ProvenanceRead;
use vauban_registry::contract::Holding;
use vauban_storage::contract::Digest;

const NOW: OffsetDateTime = datetime!(2026-12-06 12:00 UTC);
const OPENSSL: &str = "pkg:deb/debian/openssl@3.0.9-1?distro=debian-12";
const TEAM: Uuid = Uuid::from_u128(42);
const OTHERS: Uuid = Uuid::from_u128(43);
const NEVER: &str = "judging reads its inputs, never writes them";

const COMPLIANT: char = 'a';
const REFUSED: char = 'b';
const WAIVED_FOR_THE_TEAM: char = 'c';
const PARTIAL: char = 'd';
const NEVER_COMPOSED: char = 'e';
const NOT_MATCHED_YET: char = 'f';

fn digest(name: char) -> Digest {
    format!("sha256:{}", name.to_string().repeat(64))
        .parse()
        .expect("a well-formed digest")
}

fn held(name: char, repository: &str, authority: Uuid) -> Holding {
    Holding {
        digest: digest(name),
        repository: repository.to_owned(),
        authority,
        is_released: false,
        aged_from: NOW - Duration::days(1),
    }
}

/// Every kind once in the team's repository, and in another where its waiver does not reach.
fn a_mixed_page() -> Vec<Holding> {
    let kinds = [
        COMPLIANT,
        REFUSED,
        WAIVED_FOR_THE_TEAM,
        PARTIAL,
        NEVER_COMPOSED,
        NOT_MATCHED_YET,
    ];
    let team = kinds.map(|kind| held(kind, "team/app", TEAM));
    let others = kinds.map(|kind| held(kind, "others/app", OTHERS));
    team.into_iter().chain(others).collect()
}

fn critical(advisory: &str) -> PublishedFinding {
    PublishedFinding {
        advisory: advisory.to_owned(),
        feed: "Debian".to_owned(),
        component: OPENSSL.to_owned(),
        path: "/var/lib/dpkg/status".to_owned(),
        severity: Some("CRITICAL".to_owned()),
        scoring: Scoring::NotScoredYet,
        fixed_version: None,
        is_version_compared: true,
        is_informational: false,
    }
}

/// An install holding one artefact of each kind, counting how often each input is read.
#[derive(Default)]
struct Install {
    kept: Mutex<Vec<KeptVerdict>>,
    reads: Mutex<HashMap<&'static str, usize>>,
    /// The artefact whose findings cannot be read, alone or in a page.
    unreadable: Option<char>,
    /// The artefact a page's matching says nothing of.
    unanswered: Option<char>,
    /// The artefact something attached to is still to be read, where a rule requires a signature.
    unread: Option<char>,
    /// The declared repositories no rule is inherited by.
    exempted: Vec<String>,
}

impl Install {
    fn count(&self, input: &'static str) {
        let mut reads = self.reads.lock().expect("not poisoned");
        *reads.entry(input).or_default() += 1;
    }

    fn reads(&self) -> HashMap<&'static str, usize> {
        self.reads.lock().expect("not poisoned").clone()
    }

    fn kept(&self) -> Vec<KeptVerdict> {
        self.kept.lock().expect("not poisoned").clone()
    }

    fn quality(artefact: &str) -> Option<CompositionQuality> {
        if artefact == digest(NEVER_COMPOSED).to_string() {
            None
        } else if artefact == digest(PARTIAL).to_string() {
            Some(CompositionQuality::Partial {
                reasons: vec![PartialReason {
                    path: "/var/lib/rpm/rpmdb.sqlite".to_owned(),
                    detail: "truncated".to_owned(),
                }],
            })
        } else {
            Some(CompositionQuality::Complete)
        }
    }

    fn findings(&self, artefact: &str) -> Result<Vec<PublishedFinding>, FindingsUnavailable> {
        let is = |kind: char| artefact == digest(kind).to_string();
        if self.unreadable.is_some_and(is) {
            return Err(FindingsUnavailable("down".into()));
        }
        Ok(if is(REFUSED) {
            vec![critical("CVE-2026-1")]
        } else if is(WAIVED_FOR_THE_TEAM) {
            vec![critical("CVE-2026-2")]
        } else {
            vec![]
        })
    }

    fn matching(artefact: &str) -> Matching {
        if artefact == digest(NOT_MATCHED_YET).to_string() {
            Matching::Awaited
        } else {
            Matching::Settled
        }
    }

    fn key(repository: &str, digest: &Digest) -> VerdictKey {
        VerdictKey {
            repository: repository.to_owned(),
            artefact_digest: digest.to_string(),
            artefact_facts_version: 1,
            matched_facts_version: 1,
            provenance_revision: 0,
            policy_version: 1,
            advisory_set_version: 7,
            waiver_set_version: 1,
            signing_indexes: String::new(),
        }
    }
}

impl VerdictKeys for &Install {
    async fn current(
        &self,
        repository: &str,
        _: uuid::Uuid,
        digest: &Digest,
    ) -> Result<VerdictKey, VerdictKeysError> {
        self.count("key");
        Ok(Install::key(repository, digest))
    }
    async fn current_among(&self, page: &[Holding]) -> Result<Vec<VerdictKey>, VerdictKeysError> {
        self.count("keys of the page");
        Ok(page
            .iter()
            .map(|holding| Install::key(&holding.repository, &holding.digest))
            .collect())
    }
    async fn signing_indexes_among(
        &self,
        page: &[Holding],
    ) -> Result<Vec<String>, VerdictKeysError> {
        self.count("indexes listing the page, read again");
        Ok(page.iter().map(|_| String::new()).collect())
    }
}

impl VerdictCache for Install {
    async fn ever_judged(&self, _: &VerdictKey) -> Result<bool, VerdictCacheError> {
        Ok(false)
    }

    async fn find(&self, key: &VerdictKey) -> Result<Option<Verdict>, VerdictCacheError> {
        self.count("cached verdict");
        let kept = self.kept();
        let found = kept.into_iter().find(|kept| kept.verdict.key() == key);
        Ok(found.map(|kept| kept.verdict))
    }
    async fn keep(
        &self,
        verdict: &Verdict,
        valid_until: Option<OffsetDateTime>,
    ) -> Result<Verdict, VerdictCacheError> {
        self.count("kept verdict");
        self.kept.lock().expect("not poisoned").push(KeptVerdict {
            verdict: verdict.clone(),
            valid_until,
            is_judged_on_claims: false,
        });
        Ok(verdict.clone())
    }
    async fn find_among(
        &self,
        keys: &[VerdictKey],
    ) -> Result<Vec<Option<Verdict>>, VerdictCacheError> {
        self.count("cached verdicts of the page");
        let kept = self.kept();
        let verdict_under = |key| kept.iter().find(|kept| kept.verdict.key() == key);
        Ok(keys
            .iter()
            .map(|key| verdict_under(key).map(|kept| kept.verdict.clone()))
            .collect())
    }
    async fn keep_among(
        &self,
        verdicts: &[KeptVerdict],
    ) -> Result<Vec<Verdict>, VerdictCacheError> {
        self.count("kept verdicts of the page");
        let mut kept = self.kept.lock().expect("not poisoned");
        kept.extend_from_slice(verdicts);
        Ok(verdicts.iter().map(|kept| kept.verdict.clone()).collect())
    }
}

impl ArtefactCompositions for &Install {
    async fn quality(&self, digest: &str) -> Result<Option<CompositionQuality>, ReadModelError> {
        self.count("composition");
        Ok(Install::quality(digest))
    }
    async fn occurrences(&self, _: &str) -> Result<Vec<Occurrence>, ReadModelError> {
        self.count("occurrences");
        Ok(vec![])
    }
    async fn facts_version(&self, _: &str) -> Result<i64, ReadModelError> {
        unreachable!("the verdict key reads the facts version")
    }
    async fn quality_among(
        &self,
        digests: &[String],
    ) -> Result<HashMap<String, CompositionQuality>, ReadModelError> {
        self.count("compositions of the page");
        Ok(digests
            .iter()
            .filter_map(|digest| Some((digest.clone(), Install::quality(digest)?)))
            .collect())
    }
    async fn occurrences_among(
        &self,
        _: &[String],
    ) -> Result<HashMap<String, Vec<Occurrence>>, ReadModelError> {
        self.count("occurrences of the page");
        Ok(HashMap::new())
    }
}

impl AwaitedCompositions for &Install {
    async fn why_uncomposed(&self, _: &Digest) -> Result<Uncomposed, ReadModelError> {
        Ok(Uncomposed::Never)
    }
}

impl ArtefactFindings for &Install {
    async fn of(&self, digest: &str) -> Result<Vec<PublishedFinding>, FindingsUnavailable> {
        self.count("findings");
        self.findings(digest)
    }
    async fn of_among(
        &self,
        digests: &[String],
    ) -> Result<HashMap<String, Vec<PublishedFinding>>, FindingsUnavailable> {
        self.count("findings of the page");
        digests
            .iter()
            .map(|digest| Ok((digest.clone(), self.findings(digest)?)))
            .collect()
    }
    async fn matching_of(&self, digest: &str) -> Result<Matching, FindingsUnavailable> {
        self.count("matching");
        Ok(Install::matching(digest))
    }
    async fn matching_among(
        &self,
        digests: &[String],
    ) -> Result<HashMap<String, Matching>, FindingsUnavailable> {
        self.count("matching of the page");
        let is_answered = |artefact: &str| {
            let unanswered = self.unanswered.map(|kind| digest(kind).to_string());
            unanswered.is_none_or(|unanswered| unanswered != artefact)
        };
        Ok(digests
            .iter()
            .filter(|digest| is_answered(digest))
            .map(|digest| (digest.clone(), Install::matching(digest)))
            .collect())
    }
}

impl AdvisoryRecords for &Install {
    async fn named(&self, _: &str) -> Result<Vec<NamedRecord>, FindingsUnavailable> {
        unreachable!("only a waiver to grant names an advisory")
    }

    async fn recorded(&self, _: &[String]) -> Result<Vec<NamedRecord>, FindingsUnavailable> {
        Ok(Vec::new())
    }
}

impl CurrentAdvisorySet for &Install {
    async fn version(&self) -> Result<i64, AdvisorySetUnavailable> {
        unreachable!("the verdict key reads the advisory set's version")
    }
    async fn refreshed_at(&self) -> Result<Option<OffsetDateTime>, AdvisorySetUnavailable> {
        self.count("when advisories were refreshed");
        Ok(Some(NOW - Duration::hours(1)))
    }
}

/// Refuses anything high or worse, and any licence it cannot read.
impl InheritedPolicies for &Install {
    async fn current(&self) -> Result<(i64, InheritedPolicy), PoliciesError> {
        self.count("policy");
        let authored = |id: &str, rule| AuthoredRule {
            id: id.to_owned(),
            author: "alice".to_owned(),
            modified_at: datetime!(2026-12-01 09:00 UTC),
            disabled_for: self.exempted.clone(),
            rule,
        };
        let minimum = Severity::High;
        let maximum_age_days = 30;
        let mut rules = vec![
            authored("no-high", Rule::SeverityThreshold { minimum }),
            authored("licence-known", Rule::UndeterminedLicence),
            authored("recent", Rule::ArtefactStaleness { maximum_age_days }),
        ];
        if self.unread.is_some() {
            rules.push(authored("signed", Rule::SignatureRequired));
        }
        let policy = Policy::new(rules).expect("rules of distinct names");
        let declared = [(TEAM, "team".to_owned()), (OTHERS, "others".to_owned())];
        Ok((1, InheritedPolicy::new(policy, declared)))
    }
}

/// One waiver, granted on the team's authority.
impl Waivers for &Install {
    async fn current_version(&self) -> Result<i64, WaiversError> {
        unreachable!("the verdict key reads the waiver-set version")
    }
    async fn current(&self, now: OffsetDateTime) -> Result<(i64, Vec<Waiver>), WaiversError> {
        self.count("waivers");
        let request = WaiverRequest {
            advisory: "CVE-2026-2".to_owned(),
            scope: WaiverScope::Component {
                component: OPENSSL.to_owned(),
            },
            authority: TEAM,
            justification: "Not reachable from the service".to_owned(),
            expires_at: now + Duration::days(7),
        };
        let waiver = Waiver::grant(request, now - Duration::days(1));
        Ok((1, vec![waiver.expect("a justified waiver within the cap")]))
    }
    async fn keep(&self, _: &Waiver, _: PrincipalId) -> Result<i64, WaiversError> {
        unreachable!("{NEVER}")
    }
    async fn revoke(
        &self,
        _: Uuid,
        _: PrincipalId,
        _: OffsetDateTime,
    ) -> Result<i64, WaiversError> {
        unreachable!("{NEVER}")
    }
    async fn live(&self, _: OffsetDateTime) -> Result<Vec<Waiver>, WaiversError> {
        unreachable!("judging reads the waivers with their version")
    }
    async fn lapse(&self, _: OffsetDateTime) -> Result<Vec<Waiver>, WaiversError> {
        unreachable!("{NEVER}")
    }
    async fn expiring_within(
        &self,
        _: OffsetDateTime,
        _: Duration,
    ) -> Result<Vec<Waiver>, WaiversError> {
        unreachable!("{NEVER}")
    }
}

impl ProvenanceEvidence for &Install {
    async fn has_unread_attachments(
        &self,
        asked: &Digest,
        _: &str,
    ) -> Result<bool, ProvenanceEvidenceError> {
        Ok(self.unread.is_some_and(|unread| digest(unread) == *asked))
    }

    async fn of(&self, _: &Digest, _: &str, _: Uuid) -> Result<Evidence, ProvenanceEvidenceError> {
        Ok(Evidence {
            signature: SignatureStanding::Untrusted(SignatureShortfall::Unsigned),
            trusted_by: None,
            provenance: ProvenanceRead::Attached(Vec::new()),
            signed_index: None,
            index_provenances: vec![],
        })
    }
}

fn judging(install: &Install) -> impl JudgeArtefact {
    ArtefactJudging {
        keys: install,
        cache: install,
        compositions: install,
        awaited: install,
        findings: install,
        advisory_set: install,
        policies: install,
        waivers: install,
        provenance: install,
        supply: NothingSupplied,
    }
}

async fn judged_alone(install: &Install, page: &[Holding]) -> Vec<Verdict> {
    let mut verdicts = Vec::new();
    for holding in page {
        let verdict = judging(install)
            .judge(
                &holding.repository,
                holding.authority,
                &holding.digest,
                holding.aged_from,
                NOW,
            )
            .await;
        verdicts.push(verdict.expect("every input is readable"));
    }
    verdicts
}

async fn judged_at_once(install: &Install, page: &[Holding]) -> Vec<Verdict> {
    let judged = judging(install).judge_among(page, NOW).await;
    judged
        .into_iter()
        .map(|verdict| verdict.expect("every input is readable"))
        .collect()
}

/// A verdict with its denial's reference set aside: each refusal mints one of its own.
fn unreferenced(verdict: Verdict) -> Verdict {
    match verdict {
        Verdict::NonCompliant { key, mut denial } => {
            denial.reference = DenialRef::from_kept(String::new());
            Verdict::NonCompliant { key, denial }
        }
        other => other,
    }
}

fn unreferenced_kept(install: &Install) -> Vec<KeptVerdict> {
    let kept = install.kept().into_iter();
    kept.map(|kept| KeptVerdict {
        verdict: unreferenced(kept.verdict),
        valid_until: kept.valid_until,
        ..kept
    })
    .collect()
}

#[tokio::test]
async fn each_holding_of_a_page_reaches_the_verdict_it_would_alone() {
    let page = a_mixed_page();
    let alone = judged_alone(&Install::default(), &page).await;

    let at_once = judged_at_once(&Install::default(), &page).await;

    let alone: Vec<Verdict> = alone.into_iter().map(unreferenced).collect();
    let at_once: Vec<Verdict> = at_once.into_iter().map(unreferenced).collect();
    assert_eq!(at_once, alone);
}

#[tokio::test]
async fn a_page_keeps_the_verdicts_each_holding_alone_would_and_for_as_long() {
    let page = a_mixed_page();
    let (alone, at_once) = (Install::default(), Install::default());
    judged_alone(&alone, &page).await;

    judged_at_once(&at_once, &page).await;

    assert_eq!(unreferenced_kept(&at_once), unreferenced_kept(&alone));
}

#[tokio::test]
async fn a_page_reads_each_input_once() {
    let install = Install::default();

    judged_at_once(&install, &a_mixed_page()).await;

    let once = [
        "keys of the page",
        "cached verdicts of the page",
        "compositions of the page",
        "matching of the page",
        "policy",
        "waivers",
        "when advisories were refreshed",
        "occurrences of the page",
        "findings of the page",
        "indexes listing the page, read again",
        "kept verdicts of the page",
    ];
    assert_eq!(install.reads(), HashMap::from(once.map(|input| (input, 1))));
}

#[tokio::test]
async fn a_page_larger_than_is_judged_at_once_reads_no_more_of_it_together() {
    let install = Install::default();
    let page: Vec<Holding> = (0..=JUDGED_AT_ONCE)
        .map(|held_there| held(COMPLIANT, &format!("team/{held_there}"), TEAM))
        .collect();

    let judged = judged_at_once(&install, &page).await;

    let repositories: Vec<&str> = judged
        .iter()
        .map(|verdict| verdict.key().repository.as_str())
        .collect();
    let asked: Vec<&str> = page
        .iter()
        .map(|holding| holding.repository.as_str())
        .collect();
    assert_eq!(repositories, asked);
    assert_eq!(install.reads()["findings of the page"], 2);
}

#[tokio::test]
async fn a_holding_judged_already_keeps_its_verdict_among_those_judged_now() {
    let install = Install::default();
    let page = a_mixed_page();
    let already = judged_alone(&install, &page[1..2]).await;

    let at_once = judged_at_once(&install, &page).await;

    assert_eq!(at_once[1..2], already);
}

#[tokio::test]
async fn a_page_judged_already_reads_no_input_again() {
    let install = Install::default();
    let page = [held(COMPLIANT, "team/app", TEAM)];
    judged_at_once(&install, &page).await;

    judged_at_once(&install, &page).await;

    assert_eq!(install.reads()["findings of the page"], 1);
}

#[tokio::test]
async fn an_artefact_that_cannot_be_judged_keeps_no_other_of_its_page_from_it() {
    let install = Install {
        unreadable: Some(REFUSED),
        ..Install::default()
    };
    let page = [COMPLIANT, REFUSED, NEVER_COMPOSED].map(|kind| held(kind, "team/app", TEAM));

    let judged = judging(&install).judge_among(&page, NOW).await;

    assert!(matches!(
        judged.as_slice(),
        [
            Ok(Verdict::Compliant { .. }),
            Err(_),
            Ok(Verdict::Unevaluable {
                reason: UnevaluableReason::CompositionUnknown,
                ..
            })
        ]
    ));
}

#[tokio::test]
async fn an_artefact_its_page_s_matching_says_nothing_of_is_not_judged_on_its_findings() {
    let install = Install {
        unanswered: Some(COMPLIANT),
        ..Install::default()
    };

    let judged = judged_at_once(&install, &[held(COMPLIANT, "team/app", TEAM)]).await;

    assert!(matches!(
        judged.as_slice(),
        [Verdict::Unevaluable {
            reason: UnevaluableReason::FindingsNotMatched,
            ..
        }]
    ));
    assert!(install.kept().is_empty());
}

#[tokio::test]
async fn an_artefact_of_a_page_waits_for_its_attachments_and_holds_back_no_other() {
    let install = Install {
        unread: Some(COMPLIANT),
        ..Install::default()
    };
    let page = [COMPLIANT, REFUSED].map(|kind| held(kind, "team/app", TEAM));

    let judged = judged_at_once(&install, &page).await;

    assert!(
        matches!(
            judged.as_slice(),
            [
                Verdict::Unevaluable {
                    reason: UnevaluableReason::AttachmentsNotRead,
                    ..
                },
                Verdict::NonCompliant { .. }
            ]
        ),
        "{judged:?}"
    );
    assert_eq!(install.kept().len(), 1);
}

#[tokio::test]
async fn a_page_is_not_judged_by_a_rule_disabled_for_the_declared_repository_it_is_reached_under() {
    let install = Install {
        exempted: vec!["team".to_owned()],
        ..Install::default()
    };
    let page = [
        held(REFUSED, "team/app", TEAM),
        held(REFUSED, "others/app", OTHERS),
    ];

    let judged = judged_at_once(&install, &page).await;

    assert!(
        matches!(
            judged.as_slice(),
            [Verdict::Compliant { .. }, Verdict::NonCompliant { .. }]
        ),
        "{judged:?}"
    );
}
