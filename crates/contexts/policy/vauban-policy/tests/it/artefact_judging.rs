use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use vauban_intel::contract::{BaseScore, Scoring};
use vauban_provenance::contract::{SignatureShortfall, SignatureStanding};

use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use vauban_composition::contract::{
    ArtefactCompositions, AwaitedCompositions, CompositionQuality, Occurrence, ReadModelError,
    Uncomposed, UnknownReason,
};
use vauban_identity_contract::PrincipalId;
use vauban_intel::contract::{
    AdvisoryRecords, AdvisorySetUnavailable, ArtefactFindings, CurrentAdvisorySet,
    FindingsUnavailable, Matching, NamedRecord, PublishedFinding,
};
use vauban_policy::application::ArtefactJudging;
use vauban_policy::application::port::{
    Claiming, DecideUnderDraft, Evidence, ForeseeJudgement, ForeseeVerdict, InheritedPolicies,
    JudgeArtefact, Judgement, KeptVerdict, PoliciesError, ProvenanceEvidence,
    ProvenanceEvidenceError, SignedSupply, SignedSupplyError, StandIn, VerdictCache,
    VerdictCacheError, VerdictKeys, VerdictKeysError, Waivers, WaiversError,
};
use vauban_policy::domain::{
    AuthoredRule, Decision, Denial, Finding, IndexProvenances, InheritedPolicy, JudgedFinding,
    Policy, RefusalKind, Rule, Severity, SuppliedComposition, SupplySigner, SupplyStanding,
    UnevaluableReason, Verdict, VerdictKey, Waiver, WaiverRequest, WaiverScope,
};
use vauban_policy::infrastructure::NothingSupplied;
use vauban_policy_contract::{PromotionDecision, PromotionGate, PromotionPreview, Unevaluable};
use vauban_provenance::contract::ProvenanceRead;
use vauban_registry::contract::Holding;
use vauban_storage::contract::Digest;

const NOW: OffsetDateTime = datetime!(2026-12-06 12:00 UTC);
const PUSHED_AT: OffsetDateTime = datetime!(2026-12-05 12:00 UTC);
const REPOSITORY: &str = "team/app";
const AUTHORITY: Uuid = Uuid::from_u128(42);
const NEVER: &str = "judging reads its inputs, never writes them";

fn digest() -> Digest {
    format!("sha256:{}", "ab".repeat(32))
        .parse()
        .expect("a well-formed digest")
}

fn key() -> VerdictKey {
    VerdictKey {
        repository: REPOSITORY.to_owned(),
        artefact_digest: digest().to_string(),
        artefact_facts_version: 1,
        matched_facts_version: 0,
        provenance_revision: 0,
        policy_version: 1,
        advisory_set_version: 1,
        waiver_set_version: 1,
        signing_indexes: String::new(),
    }
}

struct Keys;

impl VerdictKeys for Keys {
    async fn current(
        &self,
        _: &str,
        _: uuid::Uuid,
        _: &Digest,
    ) -> Result<VerdictKey, VerdictKeysError> {
        Ok(key())
    }
}

#[derive(Default)]
struct Cache {
    /// Whether the artefact was judged before, under another key.
    was_judged: bool,
    held: Option<Verdict>,
    kept: Mutex<Vec<Verdict>>,
    /// When each verdict kept stops being found, in the order kept.
    kept_until: Mutex<Vec<Option<OffsetDateTime>>>,
    /// Whether each verdict kept was judged on a signed SBOM's claims, in the order kept.
    kept_on_claims: Mutex<Vec<bool>>,
}

impl VerdictCache for Cache {
    async fn ever_judged(&self, _: &VerdictKey) -> Result<bool, VerdictCacheError> {
        Ok(self.was_judged)
    }

    async fn find(&self, _: &VerdictKey) -> Result<Option<Verdict>, VerdictCacheError> {
        Ok(self.held.clone())
    }
    async fn keep(
        &self,
        verdict: &Verdict,
        valid_until: Option<OffsetDateTime>,
    ) -> Result<Verdict, VerdictCacheError> {
        self.kept
            .lock()
            .expect("the cache is not poisoned")
            .push(verdict.clone());
        self.kept_until
            .lock()
            .expect("the cache is not poisoned")
            .push(valid_until);
        Ok(verdict.clone())
    }

    async fn keep_among(
        &self,
        verdicts: &[KeptVerdict],
    ) -> Result<Vec<Verdict>, VerdictCacheError> {
        let mut held = Vec::with_capacity(verdicts.len());
        for kept in verdicts {
            self.kept_on_claims
                .lock()
                .expect("the cache is not poisoned")
                .push(kept.is_judged_on_claims);
            held.push(self.keep(&kept.verdict, kept.valid_until).await?);
        }
        Ok(held)
    }
}

/// Composition's record of the artefact: `None` until composition records it. Counts the reads
/// of its occurrences.
struct Compositions {
    quality: Option<CompositionQuality>,
    occurrences_read: AtomicUsize,
}

impl Compositions {
    fn of(quality: Option<CompositionQuality>) -> Self {
        Self {
            quality,
            occurrences_read: AtomicUsize::new(0),
        }
    }
}

impl ArtefactCompositions for Compositions {
    async fn quality(&self, _: &str) -> Result<Option<CompositionQuality>, ReadModelError> {
        Ok(self.quality.clone())
    }
    async fn occurrences(&self, _: &str) -> Result<Vec<Occurrence>, ReadModelError> {
        self.occurrences_read.fetch_add(1, Ordering::SeqCst);
        Ok(vec![])
    }
    async fn facts_version(&self, _: &str) -> Result<i64, ReadModelError> {
        unreachable!("the verdict key reads the facts version")
    }
    async fn quality_among(
        &self,
        digests: &[String],
    ) -> Result<HashMap<String, CompositionQuality>, ReadModelError> {
        Ok(self
            .quality
            .iter()
            .flat_map(|quality| digests.iter().map(|d| (d.clone(), quality.clone())))
            .collect())
    }
    async fn occurrences_among(
        &self,
        _: &[String],
    ) -> Result<HashMap<String, Vec<Occurrence>>, ReadModelError> {
        Ok(HashMap::new())
    }
}

/// Whether composition will record the artefacts it has recorded nothing of, or unreadable.
struct Awaited(Result<Uncomposed, ()>);

impl AwaitedCompositions for Awaited {
    async fn why_uncomposed(&self, _: &Digest) -> Result<Uncomposed, ReadModelError> {
        self.0.map_err(|()| ReadModelError("down".into()))
    }
}

/// Matching's findings for the artefact, or unreadable.
struct Findings {
    found: Result<Vec<PublishedFinding>, ()>,
    matching: Matching,
}

impl Findings {
    fn matched(found: Result<Vec<PublishedFinding>, ()>) -> Self {
        Self {
            found,
            matching: Matching::Settled,
        }
    }
}

impl ArtefactFindings for Findings {
    async fn of(&self, _: &str) -> Result<Vec<PublishedFinding>, FindingsUnavailable> {
        self.found
            .clone()
            .map_err(|()| FindingsUnavailable("down".into()))
    }
    async fn of_among(
        &self,
        digests: &[String],
    ) -> Result<HashMap<String, Vec<PublishedFinding>>, FindingsUnavailable> {
        let found = self
            .found
            .clone()
            .map_err(|()| FindingsUnavailable("down".into()))?;
        Ok(digests
            .iter()
            .filter(|_| !found.is_empty())
            .map(|d| (d.clone(), found.clone()))
            .collect())
    }

    async fn matching_of(&self, _: &str) -> Result<Matching, FindingsUnavailable> {
        Ok(self.matching)
    }

    async fn matching_among(
        &self,
        digests: &[String],
    ) -> Result<HashMap<String, Matching>, FindingsUnavailable> {
        let matching = self.matching;
        Ok(digests.iter().map(|d| (d.clone(), matching)).collect())
    }
}

impl AdvisoryRecords for Findings {
    async fn named(&self, _: &str) -> Result<Vec<NamedRecord>, FindingsUnavailable> {
        unreachable!("only a waiver to grant names an advisory")
    }

    /// The feeds keep one record, which comes from the CVE these specs waive.
    async fn recorded(&self, ids: &[String]) -> Result<Vec<NamedRecord>, FindingsUnavailable> {
        let coming_from_it = NamedRecord {
            id: COMING_FROM_IT.to_owned(),
            aliases: Vec::new(),
            upstream: vec!["CVE-2026-1234".to_owned()],
        };
        Ok(vec![coming_from_it]
            .into_iter()
            .filter(|record| ids.contains(&record.id))
            .collect())
    }
}

/// Advisories last refreshed at the instant it holds, or never.
struct AdvisorySet(Option<OffsetDateTime>);

impl CurrentAdvisorySet for AdvisorySet {
    async fn version(&self) -> Result<i64, AdvisorySetUnavailable> {
        Ok(key().advisory_set_version)
    }
    async fn refreshed_at(&self) -> Result<Option<OffsetDateTime>, AdvisorySetUnavailable> {
        Ok(self.0)
    }
}

struct Install(Policy);

impl InheritedPolicies for Install {
    async fn current(&self) -> Result<(i64, InheritedPolicy), PoliciesError> {
        Ok((1, InheritedPolicy::new(self.0.clone(), [])))
    }
}

/// The policy in force, saved as version 2 after the verdict key read version 1.
struct SavedMeanwhile(Policy);

impl InheritedPolicies for SavedMeanwhile {
    async fn current(&self) -> Result<(i64, InheritedPolicy), PoliciesError> {
        Ok((
            key().policy_version + 1,
            InheritedPolicy::new(self.0.clone(), []),
        ))
    }
}

struct Register(Vec<Waiver>);

impl Waivers for Register {
    async fn current_version(&self) -> Result<i64, WaiversError> {
        unreachable!("the verdict key reads the waiver-set version")
    }
    async fn current(&self, _: OffsetDateTime) -> Result<(i64, Vec<Waiver>), WaiversError> {
        Ok((key().waiver_set_version, self.0.clone()))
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
        Ok(self.0.clone())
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

/// No signature verified, with something attached still to be read or not.
struct Unsigned {
    has_unread: bool,
}

const ALL_READ: Unsigned = Unsigned { has_unread: false };

impl ProvenanceEvidence for Unsigned {
    async fn has_unread_attachments(
        &self,
        _: &Digest,
        _: &str,
    ) -> Result<bool, ProvenanceEvidenceError> {
        Ok(self.has_unread)
    }

    async fn of(&self, _: &Digest, _: &str, _: Uuid) -> Result<Evidence, ProvenanceEvidenceError> {
        Ok(Evidence {
            signature: SignatureStanding::Untrusted(SignatureShortfall::Unsigned),
            trusted_by: None,
            provenance: ProvenanceRead::Attached(Vec::new()),
            index_provenances: vec![],
            signed_index: None,
        })
    }
}

/// No signature verified, nothing attached unread, and something referring to the artefact still
/// to be read.
struct ReferrerUnread;

impl ProvenanceEvidence for ReferrerUnread {
    async fn has_unread_attachments(
        &self,
        _: &Digest,
        _: &str,
    ) -> Result<bool, ProvenanceEvidenceError> {
        Ok(false)
    }

    async fn has_unread_referrers(
        &self,
        _: &Digest,
        _: &str,
    ) -> Result<bool, ProvenanceEvidenceError> {
        Ok(true)
    }

    async fn of(
        &self,
        digest: &Digest,
        repository: &str,
        authority: Uuid,
    ) -> Result<Evidence, ProvenanceEvidenceError> {
        ALL_READ.of(digest, repository, authority).await
    }
}

/// The key, its provenance revision moved once read again: a signature was read meanwhile.
#[derive(Default)]
struct RevisedMeanwhile(AtomicUsize);

impl VerdictKeys for RevisedMeanwhile {
    async fn current(
        &self,
        _: &str,
        _: uuid::Uuid,
        _: &Digest,
    ) -> Result<VerdictKey, VerdictKeysError> {
        let reads = self.0.fetch_add(1, Ordering::SeqCst);
        Ok(VerdictKey {
            provenance_revision: i64::from(reads > 0),
            ..key()
        })
    }
}

/// Unsigned when first read, signed by a trusted signer since, nothing left to read once asked.
#[derive(Default)]
struct SignedMeanwhile(AtomicUsize);

impl ProvenanceEvidence for SignedMeanwhile {
    async fn has_unread_attachments(
        &self,
        _: &Digest,
        _: &str,
    ) -> Result<bool, ProvenanceEvidenceError> {
        Ok(false)
    }

    async fn of(
        &self,
        digest: &Digest,
        repository: &str,
        authority: Uuid,
    ) -> Result<Evidence, ProvenanceEvidenceError> {
        let unsigned = ALL_READ.of(digest, repository, authority).await?;
        if self.0.fetch_add(1, Ordering::SeqCst) == 0 {
            return Ok(unsigned);
        }
        Ok(Evidence {
            signature: SignatureStanding::Trusted {
                identity: "release".to_owned(),
                issuer: "https://token.actions.githubusercontent.com".to_owned(),
                is_promised_only: false,
            },
            ..unsigned
        })
    }
}

fn only(rule: Rule) -> Policy {
    Policy::new(vec![AuthoredRule {
        id: "the-rule".to_owned(),
        author: "alice".to_owned(),
        modified_at: datetime!(2026-12-01 09:00 UTC),
        disabled_for: vec![],
        rule,
    }])
    .expect("one rule")
}

fn critical_finding() -> PublishedFinding {
    PublishedFinding {
        advisory: "CVE-2026-1234".to_owned(),
        feed: "Debian".to_owned(),
        component: "pkg:deb/debian/openssl@3.0.9-1?distro=debian-12".to_owned(),
        path: "/var/lib/dpkg/status".to_owned(),
        severity: Some("CRITICAL".to_owned()),
        scoring: Scoring::NotScoredYet,
        fixed_version: None,
        is_version_compared: true,
        is_informational: false,
    }
}

type Judging<'a> = ArtefactJudging<
    Keys,
    &'a Cache,
    Compositions,
    Awaited,
    Findings,
    AdvisorySet,
    Install,
    Register,
    Unsigned,
    NothingSupplied,
>;

/// A complete composition with `findings`, advisories fresh, no waiver, judged by `policy`.
fn judging<'a>(cache: &'a Cache, policy: Policy, findings: Vec<PublishedFinding>) -> Judging<'a> {
    ArtefactJudging {
        keys: Keys,
        cache,
        compositions: Compositions::of(Some(CompositionQuality::Complete)),
        awaited: Awaited(Ok(Uncomposed::Awaited)),
        findings: Findings::matched(Ok(findings)),
        advisory_set: AdvisorySet(Some(NOW - Duration::hours(1))),
        policies: Install(policy),
        waivers: Register(vec![]),
        provenance: ALL_READ,
        supply: NothingSupplied,
    }
}

fn above_high() -> Policy {
    only(Rule::SeverityThreshold {
        minimum: Severity::High,
    })
}

async fn judged(judging: &Judging<'_>) -> Verdict {
    judging
        .judge(REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, NOW)
        .await
        .expect("every input is readable")
}

fn refusing_rule(verdict: &Verdict) -> Option<&str> {
    match verdict {
        Verdict::NonCompliant { denial, .. } => Some(denial.rule.as_str()),
        _ => None,
    }
}

#[tokio::test]
async fn judges_the_artefact_by_its_findings_against_the_repository_s_policy() {
    let cache = Cache::default();
    let verdict = judged(&judging(&cache, above_high(), vec![critical_finding()])).await;
    assert_eq!(refusing_rule(&verdict), Some("the-rule"));
}

#[tokio::test]
async fn a_fix_rule_refuses_a_finding_whose_version_was_not_compared_when_its_advisory_names_a_fix()
{
    let cache = Cache::default();
    let uncompared = PublishedFinding {
        fixed_version: Some("3.0.11-1~deb12u1".to_owned()),
        is_version_compared: false,
        ..critical_finding()
    };
    let fix_available = only(Rule::FixAvailable {
        minimum: Severity::Medium,
    });

    let verdict = judged(&judging(&cache, fix_available, vec![uncompared])).await;

    assert_eq!(refusing_rule(&verdict), Some("the-rule"));
}

#[tokio::test]
async fn keeps_the_verdict_it_computes_under_the_current_key() {
    let cache = Cache::default();
    let verdict = judged(&judging(&cache, above_high(), vec![])).await;
    assert_eq!(
        *cache.kept.lock().expect("the cache is not poisoned"),
        vec![verdict]
    );
}

#[tokio::test]
async fn a_verdict_cached_under_the_current_key_is_the_answer_without_judging_again() {
    let cache = Cache {
        held: Some(Verdict::Compliant { key: key() }),
        ..Cache::default()
    };
    let verdict = judged(&judging(&cache, above_high(), vec![critical_finding()])).await;
    assert_eq!(verdict, Verdict::Compliant { key: key() });
}

#[tokio::test]
async fn an_artefact_composition_has_not_recorded_is_unevaluable() {
    let cache = Cache::default();
    let judging = Judging {
        compositions: Compositions::of(None),
        ..judging(&cache, Policy::default(), vec![])
    };
    assert_eq!(
        judged(&judging).await,
        Verdict::Unevaluable {
            key: key(),
            reason: UnevaluableReason::CompositionNotRecorded
        }
    );
}

/// The artefact with something attached to it still to be read, judged by `policy`.
fn with_an_unread_attachment<'a>(cache: &'a Cache, policy: Policy) -> Judging<'a> {
    Judging {
        provenance: Unsigned { has_unread: true },
        ..judging(cache, policy, vec![])
    }
}

#[tokio::test]
async fn an_artefact_is_not_judged_for_its_signature_until_what_is_attached_to_it_is_read() {
    let cache = Cache::default();
    let judging = with_an_unread_attachment(&cache, only(Rule::SignatureRequired));

    let verdict = judged(&judging).await;

    assert_eq!(
        verdict,
        Verdict::Unevaluable {
            key: key(),
            reason: UnevaluableReason::AttachmentsNotRead
        }
    );
    let kept = cache.kept.lock().expect("the cache is not poisoned");
    assert_eq!(*kept, vec![]);
}

#[tokio::test]
async fn an_image_is_refused_at_once_for_a_critical_finding_whatever_is_still_to_be_read() {
    let cache = Cache {
        was_judged: true,
        ..Cache::default()
    };
    let signed_and_below_high = Policy::new(vec![
        AuthoredRule {
            id: "signed".to_owned(),
            author: "alice".to_owned(),
            modified_at: datetime!(2026-12-01 09:00 UTC),
            disabled_for: vec![],
            rule: Rule::SignatureRequired,
        },
        AuthoredRule {
            id: "below-high".to_owned(),
            author: "alice".to_owned(),
            modified_at: datetime!(2026-12-01 09:00 UTC),
            disabled_for: vec![],
            rule: Rule::SeverityThreshold {
                minimum: Severity::High,
            },
        },
    ])
    .expect("two rules");
    let judging = Judging {
        provenance: Unsigned { has_unread: true },
        ..judging(&cache, signed_and_below_high, vec![critical_finding()])
    };

    assert_eq!(refusing_rule(&judged(&judging).await), Some("signed"));
}

#[tokio::test]
async fn an_artefact_is_not_refused_for_its_signature_once_one_was_read_while_it_was_judged() {
    let cache = Cache {
        was_judged: true,
        ..Cache::default()
    };
    let judging = judging(&cache, only(Rule::SignatureRequired), vec![]);
    let judging = ArtefactJudging {
        keys: RevisedMeanwhile::default(),
        cache: judging.cache,
        compositions: judging.compositions,
        awaited: judging.awaited,
        findings: judging.findings,
        advisory_set: judging.advisory_set,
        policies: judging.policies,
        waivers: judging.waivers,
        provenance: SignedMeanwhile::default(),
        supply: judging.supply,
    };

    let verdict = judging
        .judge(REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, NOW)
        .await
        .expect("every input is readable");

    assert_eq!(refusing_rule(&verdict), None, "{verdict:?}");
}

async fn unsigned_refusal() -> Verdict {
    let cache = Cache::default();
    judged(&judging(&cache, only(Rule::SignatureRequired), vec![])).await
}

/// Whether `refusal`, kept under `policy`, may yet be taken back now that its key has moved.
async fn is_awaiting_reading_once_revised(refusal: &Verdict, policy: Policy) -> bool {
    let cache = Cache::default();
    let judging = judging(&cache, policy, vec![]);
    let judging = ArtefactJudging {
        keys: RevisedMeanwhile(AtomicUsize::new(1)),
        cache: judging.cache,
        compositions: judging.compositions,
        awaited: judging.awaited,
        findings: judging.findings,
        advisory_set: judging.advisory_set,
        policies: judging.policies,
        waivers: judging.waivers,
        provenance: judging.provenance,
        supply: judging.supply,
    };
    judging
        .is_awaiting_reading(refusal, REPOSITORY, AUTHORITY, &digest())
        .await
        .expect("every input is readable")
}

#[tokio::test]
async fn a_kept_refusal_may_yet_be_taken_back_once_what_it_awaited_was_read_since() {
    let refusal = unsigned_refusal().await;

    assert!(is_awaiting_reading_once_revised(&refusal, only(Rule::SignatureRequired)).await);
}

#[tokio::test]
async fn a_kept_refusal_for_a_finding_stands_whatever_was_read_since() {
    let cache = Cache::default();
    let refusal = judged(&judging(&cache, above_high(), vec![critical_finding()])).await;

    assert_eq!(refusing_rule(&refusal), Some("the-rule"));
    assert!(!is_awaiting_reading_once_revised(&refusal, above_high()).await);
}

#[tokio::test]
async fn a_kept_refusal_stands_while_nothing_is_to_be_read_nor_was_since() {
    let cache = Cache::default();

    let is_awaiting = judging(&cache, only(Rule::SignatureRequired), vec![])
        .is_awaiting_reading(&unsigned_refusal().await, REPOSITORY, AUTHORITY, &digest())
        .await
        .expect("every input is readable");

    assert!(!is_awaiting);
}

#[tokio::test]
async fn an_artefact_judged_before_is_not_refused_for_its_signature_until_what_is_attached_since_is_read()
 {
    let cache = Cache {
        was_judged: true,
        ..Cache::default()
    };
    let judging = with_an_unread_attachment(&cache, only(Rule::SignatureRequired));

    assert_eq!(
        judged(&judging).await,
        Verdict::Unevaluable {
            key: key(),
            reason: UnevaluableReason::AttachmentsNotRead
        }
    );
}

#[tokio::test]
async fn a_refusal_kept_before_something_was_attached_waits_until_it_is_read() {
    let refused = judged(&judging(
        &Cache::default(),
        only(Rule::SignatureRequired),
        vec![],
    ))
    .await;
    let cache = Cache {
        was_judged: true,
        held: Some(refused),
        ..Cache::default()
    };
    let judging = with_an_unread_attachment(&cache, only(Rule::SignatureRequired));

    assert_eq!(
        judged(&judging).await,
        Verdict::Unevaluable {
            key: key(),
            reason: UnevaluableReason::AttachmentsNotRead
        }
    );
}

#[tokio::test]
async fn a_compliant_artefact_is_answered_so_while_something_attached_to_it_is_still_to_be_read() {
    let cache = Cache {
        was_judged: true,
        held: Some(Verdict::Compliant { key: key() }),
        ..Cache::default()
    };
    let judging = with_an_unread_attachment(&cache, only(Rule::SignatureRequired));

    assert_eq!(judged(&judging).await, Verdict::Compliant { key: key() });
}

/// A chart nothing composes, with something referring to it still to be read, judged by `policy`.
fn uncomposed_with_an_unread_referrer(
    cache: &Cache,
    policy: Policy,
) -> ArtefactJudging<
    Keys,
    &Cache,
    Compositions,
    Awaited,
    Findings,
    AdvisorySet,
    Install,
    Register,
    ReferrerUnread,
    NothingSupplied,
> {
    let judging = judging(cache, policy, vec![]);
    ArtefactJudging {
        keys: judging.keys,
        cache: judging.cache,
        compositions: Compositions::of(None),
        awaited: Awaited(Ok(Uncomposed::Never)),
        findings: judging.findings,
        advisory_set: judging.advisory_set,
        policies: judging.policies,
        waivers: judging.waivers,
        provenance: ReferrerUnread,
        supply: judging.supply,
    }
}

#[tokio::test]
async fn an_artefact_whose_components_must_be_known_is_not_refused_while_what_refers_to_it_is_unread()
 {
    let cache = Cache::default();
    let judging = uncomposed_with_an_unread_referrer(&cache, only(Rule::ComponentsKnown));

    let verdict = judging
        .judge(REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, NOW)
        .await
        .expect("every input is readable");

    assert_eq!(
        verdict,
        Verdict::Unevaluable {
            key: key(),
            reason: UnevaluableReason::AttachmentsNotRead
        }
    );
}

#[tokio::test]
async fn foreseeing_a_promotion_refused_for_unknown_components_says_to_ask_later_while_what_refers_to_it_is_unread()
 {
    let refused = judged(&ArtefactJudging {
        compositions: Compositions::of(None),
        awaited: Awaited(Ok(Uncomposed::Never)),
        ..judging(&Cache::default(), only(Rule::ComponentsKnown), vec![])
    })
    .await;
    let cache = Cache {
        was_judged: true,
        held: Some(refused),
        ..Cache::default()
    };
    let judging = uncomposed_with_an_unread_referrer(&cache, only(Rule::ComponentsKnown));

    let foreseen = judging
        .foresee_promotion(REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, None)
        .await;

    assert_eq!(
        foreseen,
        PromotionDecision::RefuseUnevaluable(Unevaluable::AttachmentsNotRead)
    );
}

/// No signed SBOM when first asked for one, one naming what the artefact holds since.
struct SuppliedMeanwhile {
    asked: AtomicUsize,
    since: StandsIn,
}

impl SignedSupply for SuppliedMeanwhile {
    async fn stand_in(
        &self,
        digest: &Digest,
        authority: Uuid,
        claiming: Claiming,
    ) -> Result<Option<StandIn>, SignedSupplyError> {
        if self.asked.fetch_add(1, Ordering::SeqCst) == 0 {
            return Ok(None);
        }
        (&self.since).stand_in(digest, authority, claiming).await
    }
}

#[tokio::test]
async fn an_artefact_is_not_refused_for_its_components_once_its_signed_sbom_was_read_while_it_was_judged()
 {
    let cache = Cache::default();
    let judging = uncomposed_with_an_unread_referrer(&cache, only(Rule::ComponentsKnown));
    let judging = ArtefactJudging {
        keys: judging.keys,
        cache: judging.cache,
        compositions: judging.compositions,
        awaited: judging.awaited,
        findings: judging.findings,
        advisory_set: judging.advisory_set,
        policies: judging.policies,
        waivers: judging.waivers,
        provenance: judging.provenance,
        supply: SuppliedMeanwhile {
            asked: AtomicUsize::new(0),
            since: StandsIn::holding(vec![]),
        },
    };

    let verdict = judged_on(judging).await;

    assert_eq!(refusing_rule(&verdict), None, "{verdict:?}");
}

#[tokio::test]
async fn an_artefact_refused_under_a_rule_reading_no_sbom_is_refused_while_what_refers_to_it_is_unread()
 {
    let cache = Cache::default();
    let judging = uncomposed_with_an_unread_referrer(&cache, only(Rule::SignatureRequired));

    let verdict = judging
        .judge(REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, NOW)
        .await
        .expect("every input is readable");

    assert_eq!(refusing_rule(&verdict), Some("the-rule"));
}

#[tokio::test]
async fn an_artefact_is_not_judged_for_its_provenance_until_what_is_attached_to_it_is_read() {
    let cache = Cache::default();
    let provenance = Rule::ProvenanceRequired {
        builder: None,
        source: None,
    };

    let verdict = judged(&with_an_unread_attachment(&cache, only(provenance))).await;

    assert!(verdict.is_awaiting_attachments(), "{verdict:?}");
}

#[tokio::test]
async fn an_artefact_no_rule_judges_the_attachments_of_is_judged_without_reading_them() {
    let cache = Cache::default();

    let verdict = judged(&with_an_unread_attachment(&cache, above_high())).await;

    assert_eq!(verdict, Verdict::Compliant { key: key() });
}

#[tokio::test]
async fn an_artefact_waits_on_no_rule_disabled_for_its_repository() {
    let cache = Cache::default();
    let disabled_here = Policy::new(vec![AuthoredRule {
        id: "signed".to_owned(),
        author: "alice".to_owned(),
        modified_at: datetime!(2026-12-01 09:00 UTC),
        disabled_for: vec![REPOSITORY.to_owned()],
        rule: Rule::SignatureRequired,
    }])
    .expect("one rule");

    let verdict = judged(&with_an_unread_attachment(&cache, disabled_here)).await;

    assert_eq!(verdict, Verdict::Compliant { key: key() });
}

#[tokio::test]
async fn an_artefact_not_matched_yet_is_unevaluable_whatever_is_found_in_it_so_far() {
    let cache = Cache::default();
    let judging = Judging {
        findings: Findings {
            found: Ok(vec![critical_finding()]),
            matching: Matching::Awaited,
        },
        ..judging(&cache, above_high(), vec![])
    };
    assert_eq!(
        judged(&judging).await,
        Verdict::Unevaluable {
            key: key(),
            reason: UnevaluableReason::FindingsNotMatched
        }
    );
}

async fn judged_uncomposed(cache: &Cache, uncomposed: Uncomposed) -> Verdict {
    judged(&Judging {
        compositions: Compositions::of(None),
        awaited: Awaited(Ok(uncomposed)),
        ..judging(cache, Policy::default(), vec![])
    })
    .await
}

fn is_nothing_kept(cache: &Cache) -> bool {
    cache
        .kept
        .lock()
        .expect("the cache is not poisoned")
        .is_empty()
}

#[tokio::test]
async fn an_artefact_nothing_will_compose_is_unevaluable_as_given_up_and_not_kept() {
    let cache = Cache::default();

    let verdict = judged_uncomposed(&cache, Uncomposed::GivenUp).await;

    assert_eq!(
        verdict,
        Verdict::Unevaluable {
            key: key(),
            reason: UnevaluableReason::CompositionGivenUp
        }
    );
    assert!(is_nothing_kept(&cache));
}

#[tokio::test]
async fn keeps_no_verdict_of_an_artefact_composition_has_not_recorded() {
    let cache = Cache::default();

    judged_uncomposed(&cache, Uncomposed::Awaited).await;

    assert!(is_nothing_kept(&cache));
}

#[tokio::test]
async fn an_artefact_nothing_will_match_is_unevaluable_as_given_up_and_not_kept() {
    let cache = Cache::default();
    let judging = Judging {
        findings: Findings {
            found: Ok(vec![]),
            matching: Matching::GivenUp,
        },
        ..judging(&cache, above_high(), vec![])
    };

    assert_eq!(
        judged(&judging).await,
        Verdict::Unevaluable {
            key: key(),
            reason: UnevaluableReason::MatchingGivenUp
        }
    );
    assert!(is_nothing_kept(&cache));
}

#[tokio::test]
async fn keeps_no_verdict_of_an_artefact_not_matched_yet() {
    let cache = Cache::default();
    let judging = Judging {
        findings: Findings {
            found: Ok(vec![]),
            matching: Matching::Awaited,
        },
        ..judging(&cache, above_high(), vec![])
    };

    judged(&judging).await;

    assert!(is_nothing_kept(&cache));
}

#[tokio::test]
async fn a_finding_whose_feed_states_no_severity_counts_as_critical() {
    let cache = Cache::default();
    let unstated = PublishedFinding {
        severity: None,
        ..critical_finding()
    };
    let verdict = judged(&judging(&cache, above_high(), vec![unstated])).await;
    assert_eq!(refusing_rule(&verdict), Some("the-rule"));
}

fn scored_without_a_severity(score: f64) -> PublishedFinding {
    PublishedFinding {
        severity: None,
        scoring: Scoring::read(BaseScore::new(score)),
        ..critical_finding()
    }
}

#[tokio::test]
async fn a_finding_whose_feed_states_only_a_score_counts_as_the_severity_it_stands_for() {
    let cache = Cache::default();
    let scored = scored_without_a_severity(6.9);
    let verdict = judged(&judging(&cache, above_high(), vec![scored])).await;
    assert_eq!(verdict, Verdict::Compliant { key: key() });
}

#[tokio::test]
async fn a_refusal_for_a_finding_whose_feed_states_only_a_score_says_the_severity_it_stands_for() {
    let cache = Cache::default();
    let scored = scored_without_a_severity(7.0);
    let verdict = judged(&judging(&cache, above_high(), vec![scored])).await;
    let severity = match &verdict {
        Verdict::NonCompliant { denial, .. } => denial.severity,
        _ => None,
    };
    assert_eq!(
        (severity, is_severity_stated(&verdict)),
        (Some(Severity::High), Some(true))
    );
}

#[tokio::test]
async fn a_severity_a_feed_states_in_words_counts_before_its_score() {
    let cache = Cache::default();
    let stated_low = PublishedFinding {
        severity: Some("LOW".to_owned()),
        ..scored_without_a_severity(9.8)
    };
    let verdict = judged(&judging(&cache, above_high(), vec![stated_low])).await;
    assert_eq!(verdict, Verdict::Compliant { key: key() });
}

fn is_severity_stated(verdict: &Verdict) -> Option<bool> {
    match verdict {
        Verdict::NonCompliant { denial, .. } => denial.is_severity_stated,
        _ => None,
    }
}

#[tokio::test]
async fn a_refusal_for_a_finding_whose_feed_states_no_severity_says_it_is_not_stated() {
    let cache = Cache::default();
    let unstated = PublishedFinding {
        severity: None,
        ..critical_finding()
    };
    let verdict = judged(&judging(&cache, above_high(), vec![unstated])).await;
    assert_eq!(is_severity_stated(&verdict), Some(false));
}

#[tokio::test]
async fn a_refusal_for_a_finding_whose_feed_states_its_severity_says_it_is_stated() {
    let cache = Cache::default();
    let verdict = judged(&judging(&cache, above_high(), vec![critical_finding()])).await;
    assert_eq!(is_severity_stated(&verdict), Some(true));
}

#[tokio::test]
async fn a_refusal_for_a_finding_matched_without_comparing_says_so() {
    let cache = Cache::default();
    let uncompared = PublishedFinding {
        is_version_compared: false,
        ..critical_finding()
    };
    let verdict = judged(&judging(&cache, above_high(), vec![uncompared])).await;
    let is_version_compared = match &verdict {
        Verdict::NonCompliant { denial, .. } => denial.is_version_compared,
        _ => None,
    };
    assert_eq!(is_version_compared, Some(false));
}

#[tokio::test]
async fn a_moderate_finding_counts_as_medium() {
    let cache = Cache::default();
    let moderate = PublishedFinding {
        severity: Some("MODERATE".to_owned()),
        ..critical_finding()
    };
    let verdict = judged(&judging(&cache, above_high(), vec![moderate])).await;
    assert_eq!(verdict, Verdict::Compliant { key: key() });
}

fn granted_on(authority: Uuid, scope: WaiverScope) -> Waiver {
    Waiver::grant(
        WaiverRequest {
            advisory: "CVE-2026-1234".to_owned(),
            scope,
            authority,
            justification: "Not reachable from the service".to_owned(),
            expires_at: NOW + Duration::days(7),
        },
        NOW - Duration::days(1),
    )
    .expect("a justified waiver within the cap")
}

/// A record that comes from CVE-2026-1234 alone.
const COMING_FROM_IT: &str = "DEBIAN-CVE-2026-1234";

/// An artefact with a critical finding of [`COMING_FROM_IT`], its CVE waived in the repository.
fn waived_by_its_cve(cache: &Cache) -> Judging<'_> {
    let coming_from_it = PublishedFinding {
        advisory: COMING_FROM_IT.to_owned(),
        ..critical_finding()
    };
    let of_the_repository = WaiverScope::Repository {
        repository: REPOSITORY.to_owned(),
    };
    Judging {
        waivers: Register(vec![granted_on(AUTHORITY, of_the_repository)]),
        ..judging(cache, above_high(), vec![coming_from_it])
    }
}

fn the_holding() -> Holding {
    Holding {
        repository: REPOSITORY.to_owned(),
        authority: AUTHORITY,
        digest: digest(),
        aged_from: PUSHED_AT,
        is_released: false,
    }
}

#[tokio::test]
async fn a_waiver_of_a_cve_clears_the_finding_of_a_record_that_comes_from_it() {
    let cache = Cache::default();

    let verdict = judged(&waived_by_its_cve(&cache)).await;

    assert_eq!(verdict, Verdict::Compliant { key: key() });
}

#[tokio::test]
async fn a_waiver_of_a_cve_clears_a_page_of_what_comes_from_it() {
    let cache = Cache::default();

    let verdicts = waived_by_its_cve(&cache)
        .judge_among(&[the_holding()], NOW)
        .await;

    assert!(matches!(
        verdicts.as_slice(),
        [Ok(Verdict::Compliant { .. })]
    ));
}

#[tokio::test]
async fn a_draft_refuses_nothing_that_comes_from_a_cve_waived() {
    let cache = Cache::default();

    let decided = waived_by_its_cve(&cache)
        .decide_among(
            &InheritedPolicy::new(above_high(), []),
            &[the_holding()],
            NOW,
        )
        .await
        .expect("every input is readable");

    assert_eq!(decided, [Decision::Compliant]);
}

#[tokio::test]
async fn a_verdict_names_the_record_a_waiver_of_its_cve_covered() {
    let cache = Cache::default();

    let judgement = waived_by_its_cve(&cache)
        .foresee_judgement(REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, NOW)
        .await
        .expect("every input is readable");

    let waived: Vec<(String, bool)> = judgement
        .findings
        .into_iter()
        .map(|judged| (judged.finding.advisory, judged.waived_by.is_some()))
        .collect();
    assert_eq!(waived, [(COMING_FROM_IT.to_owned(), true)]);
}

async fn judged_under(waiver: Waiver) -> Verdict {
    let cache = Cache::default();
    let judging = Judging {
        waivers: Register(vec![waiver]),
        ..judging(&cache, above_high(), vec![critical_finding()])
    };
    judged(&judging).await
}

fn this_repository() -> WaiverScope {
    WaiverScope::Repository {
        repository: REPOSITORY.to_owned(),
    }
}

fn the_component() -> WaiverScope {
    WaiverScope::Component {
        component: critical_finding().component,
    }
}

#[tokio::test]
async fn a_verdict_a_waiver_made_pass_is_kept_until_the_waiver_expires() {
    let cache = Cache::default();
    let judging = Judging {
        waivers: Register(vec![granted_on(AUTHORITY, this_repository())]),
        ..judging(&cache, above_high(), vec![critical_finding()])
    };

    judged(&judging).await;

    assert_eq!(
        *cache.kept_until.lock().expect("the cache is not poisoned"),
        [Some(NOW + Duration::days(7))]
    );
}

#[tokio::test]
async fn a_verdict_no_waiver_made_pass_is_kept_until_its_inputs_change() {
    let cache = Cache::default();

    judged(&judging(&cache, above_high(), vec![])).await;

    assert_eq!(
        *cache.kept_until.lock().expect("the cache is not poisoned"),
        [None]
    );
}

#[tokio::test]
async fn a_verdict_under_a_maximum_age_is_kept_until_the_artefact_reaches_it() {
    let cache = Cache::default();
    let within_30_days = only(Rule::ArtefactStaleness {
        maximum_age_days: 30,
    });

    judged(&judging(&cache, within_30_days, vec![])).await;

    assert_eq!(
        *cache.kept_until.lock().expect("the cache is not poisoned"),
        [Some(PUSHED_AT + Duration::days(30))]
    );
}

#[tokio::test]
async fn a_live_waiver_covers_the_finding_it_names() {
    let verdict = judged_under(granted_on(AUTHORITY, this_repository())).await;
    assert_eq!(verdict, Verdict::Compliant { key: key() });
}

#[tokio::test]
async fn a_waiver_naming_the_repository_granted_on_another_authority_leaves_the_finding_refusing() {
    let verdict = judged_under(granted_on(Uuid::from_u128(7), this_repository())).await;
    assert!(matches!(verdict, Verdict::NonCompliant { .. }));
}

#[tokio::test]
async fn a_component_waiver_granted_on_another_authority_leaves_the_finding_refusing() {
    let verdict = judged_under(granted_on(Uuid::from_u128(7), the_component())).await;
    assert!(matches!(verdict, Verdict::NonCompliant { .. }));
}

#[tokio::test]
async fn an_artefact_without_a_verified_signature_is_refused_by_a_rule_requiring_one() {
    let cache = Cache::default();
    let verdict = judged(&judging(&cache, only(Rule::SignatureRequired), vec![])).await;
    assert_eq!(refusing_rule(&verdict), Some("the-rule"));
}

#[tokio::test]
async fn advisories_never_refreshed_are_as_stale_as_can_be() {
    let cache = Cache::default();
    let judging = Judging {
        advisory_set: AdvisorySet(None),
        ..judging(
            &cache,
            only(Rule::AdvisoryDataStaleness {
                maximum_age_hours: 24,
            }),
            vec![],
        )
    };
    assert_eq!(refusing_rule(&judged(&judging).await), Some("the-rule"));
}

#[tokio::test]
async fn an_input_that_cannot_be_read_fails_the_judgement() {
    let cache = Cache::default();
    let judging = Judging {
        findings: Findings::matched(Err(())),
        ..judging(&cache, above_high(), vec![])
    };
    assert!(
        judging
            .judge(REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, NOW)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn a_high_finding_counts_as_high() {
    let cache = Cache::default();
    let high = PublishedFinding {
        severity: Some("HIGH".to_owned()),
        ..critical_finding()
    };
    let only_critical = only(Rule::SeverityThreshold {
        minimum: Severity::Critical,
    });
    let verdict = judged(&judging(&cache, only_critical, vec![high])).await;
    assert_eq!(verdict, Verdict::Compliant { key: key() });
}

#[tokio::test]
async fn a_low_finding_counts_as_low() {
    let cache = Cache::default();
    let low = PublishedFinding {
        severity: Some("LOW".to_owned()),
        ..critical_finding()
    };
    let from_medium = only(Rule::SeverityThreshold {
        minimum: Severity::Medium,
    });
    let verdict = judged(&judging(&cache, from_medium, vec![low])).await;
    assert_eq!(verdict, Verdict::Compliant { key: key() });
}

#[tokio::test]
async fn a_refusal_is_made_under_the_authority_of_the_repository_judged() {
    let cache = Cache::default();
    let verdict = judged(&judging(&cache, above_high(), vec![critical_finding()])).await;
    let Verdict::NonCompliant { denial, .. } = verdict else {
        panic!("a critical finding is refused above high");
    };
    assert_eq!(denial.authority, Some(AUTHORITY));
}

async fn promotion(judging: &Judging<'_>) -> PromotionDecision {
    judging
        .on_promotion(REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, None)
        .await
}

#[tokio::test]
async fn promotes_what_nothing_composes_where_no_rule_refuses_it() {
    let cache = Cache::default();
    let judging = ArtefactJudging {
        compositions: Compositions::of(None),
        awaited: Awaited(Ok(Uncomposed::Never)),
        ..judging(&cache, above_high(), vec![])
    };
    assert_eq!(promotion(&judging).await, PromotionDecision::Promote);
}

#[tokio::test]
async fn foreseeing_a_promotion_promotes_what_nothing_composes_as_promoting_would() {
    let cache = Cache::default();
    let judging = ArtefactJudging {
        compositions: Compositions::of(None),
        awaited: Awaited(Ok(Uncomposed::Never)),
        ..judging(&cache, above_high(), vec![])
    };
    let foreseen = judging
        .foresee_promotion(REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, None)
        .await;
    assert_eq!(foreseen, PromotionDecision::Promote);
}

#[tokio::test]
async fn foreseeing_a_promotion_refused_before_says_to_ask_later_while_something_attached_since_is_unread()
 {
    let refused = judged(&judging(
        &Cache::default(),
        only(Rule::SignatureRequired),
        vec![],
    ))
    .await;
    let cache = Cache {
        was_judged: true,
        held: Some(refused),
        ..Cache::default()
    };
    let judging = with_an_unread_attachment(&cache, only(Rule::SignatureRequired));

    let foreseen = judging
        .foresee_promotion(REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, None)
        .await;

    assert_eq!(
        foreseen,
        PromotionDecision::RefuseUnevaluable(Unevaluable::AttachmentsNotRead)
    );
}

#[tokio::test]
async fn refuses_to_promote_an_image_whose_composition_is_unknown_where_no_rule_refuses_it() {
    let cache = Cache::default();
    let unknown = CompositionQuality::Unknown {
        reason: UnknownReason::NoPackageDatabase,
    };
    let judging = ArtefactJudging {
        compositions: Compositions::of(Some(unknown)),
        ..judging(&cache, above_high(), vec![])
    };
    assert_eq!(
        promotion(&judging).await,
        PromotionDecision::RefuseUnevaluable(Unevaluable::CompositionUnknown)
    );
}

#[tokio::test]
async fn promotes_a_compliant_artefact() {
    let cache = Cache::default();
    let judging = judging(&cache, above_high(), vec![]);
    assert_eq!(promotion(&judging).await, PromotionDecision::Promote);
}

#[tokio::test]
async fn refuses_to_promote_a_non_compliant_artefact_naming_the_rule_and_finding() {
    let cache = Cache::default();
    let judging = judging(&cache, above_high(), vec![critical_finding()]);
    let PromotionDecision::Refuse(refusal) = promotion(&judging).await else {
        panic!("a critical finding is above high");
    };
    assert_eq!(
        (refusal.rule.as_str(), refusal.advisory.as_deref()),
        ("the-rule", Some("CVE-2026-1234"))
    );
}

#[tokio::test]
async fn an_artefact_composition_never_records_is_unevaluable_as_unknown() {
    let cache = Cache::default();
    let judging = Judging {
        compositions: Compositions::of(None),
        awaited: Awaited(Ok(Uncomposed::Never)),
        ..judging(&cache, above_high(), vec![])
    };
    assert_eq!(
        judged(&judging).await,
        Verdict::Unevaluable {
            key: key(),
            reason: UnevaluableReason::CompositionUnknown
        }
    );
}

#[tokio::test]
async fn keeps_no_verdict_when_whether_a_composition_is_awaited_cannot_be_read() {
    let cache = Cache::default();
    let judging = Judging {
        compositions: Compositions::of(None),
        awaited: Awaited(Err(())),
        ..judging(&cache, Policy::default(), vec![])
    };
    let judged = judging
        .judge(REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, NOW)
        .await;
    assert!(judged.is_err() && cache.kept.lock().expect("an unpoisoned cache").is_empty());
}

#[tokio::test]
async fn refuses_to_promote_an_artefact_composition_has_not_recorded() {
    let cache = Cache::default();
    let judging = Judging {
        compositions: Compositions::of(None),
        ..judging(&cache, Policy::default(), vec![])
    };
    assert_eq!(
        promotion(&judging).await,
        PromotionDecision::RefuseUnevaluable(Unevaluable::CompositionNotRecorded)
    );
}

#[tokio::test]
async fn refuses_to_promote_when_an_input_cannot_be_read() {
    let cache = Cache::default();
    let judging = Judging {
        findings: Findings::matched(Err(())),
        ..judging(&cache, above_high(), vec![])
    };
    assert_eq!(
        promotion(&judging).await,
        PromotionDecision::RefuseUnavailable
    );
}

#[tokio::test]
async fn foreseeing_a_verdict_keeps_none() {
    let cache = Cache::default();

    let verdict = judging(&cache, above_high(), vec![critical_finding()])
        .foresee(REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, NOW)
        .await
        .expect("every input is readable");

    assert_eq!(
        (
            refusing_rule(&verdict),
            cache.kept.lock().expect("the cache is not poisoned").len()
        ),
        (Some("the-rule"), 0)
    );
}

#[tokio::test]
async fn foreseeing_answers_with_the_verdict_cached_under_the_current_key() {
    let cache = Cache {
        held: Some(Verdict::Compliant { key: key() }),
        ..Cache::default()
    };

    let verdict = judging(&cache, above_high(), vec![critical_finding()])
        .foresee(REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, NOW)
        .await
        .expect("every input is readable");

    assert_eq!(verdict, Verdict::Compliant { key: key() });
}

fn judged_critical_finding() -> Finding {
    Finding {
        advisory: "CVE-2026-1234".to_owned(),
        component: "pkg:deb/debian/openssl@3.0.9-1?distro=debian-12".to_owned(),
        path: "/var/lib/dpkg/status".to_owned(),
        severity: Severity::Critical,
        is_severity_stated: true,
        is_version_compared: true,
        is_informational: false,
        scoring: Scoring::NotScoredYet,
        fixed_version: None,
    }
}

#[tokio::test]
async fn foreseeing_a_judgement_names_the_findings_the_verdict_was_judged_on() {
    let cache = Cache::default();

    let judgement = judging(&cache, above_high(), vec![critical_finding()])
        .foresee_judgement(REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, NOW)
        .await
        .expect("every input is readable");

    assert_eq!(
        judgement.findings,
        [JudgedFinding {
            finding: judged_critical_finding(),
            waived_by: None,
        }]
    );
}

#[tokio::test]
async fn foreseeing_a_judgement_names_the_waiver_that_covers_a_finding() {
    let cache = Cache::default();
    let waiver = granted_on(AUTHORITY, this_repository());
    let judging = Judging {
        waivers: Register(vec![waiver.clone()]),
        ..judging(&cache, above_high(), vec![critical_finding()])
    };

    let judgement = judging
        .foresee_judgement(REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, NOW)
        .await
        .expect("every input is readable");

    assert_eq!(
        (judgement.verdict, judgement.findings),
        (
            Verdict::Compliant { key: key() },
            vec![JudgedFinding {
                finding: judged_critical_finding(),
                waived_by: Some(waiver.id),
            }]
        )
    );
}

#[tokio::test]
async fn foreseeing_a_judgement_answers_the_verdict_kept_under_the_current_key_with_the_findings_judged_now()
 {
    let kept = Verdict::NonCompliant {
        key: key(),
        denial: Box::new(Denial::mint(
            "the-rule".to_owned(),
            "alex".to_owned(),
            NOW - Duration::days(2),
        )),
    };
    let cache = Cache {
        held: Some(kept.clone()),
        ..Cache::default()
    };

    let judgement = judging(&cache, above_high(), vec![critical_finding()])
        .foresee_judgement(REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, NOW)
        .await
        .expect("every input is readable");

    assert_eq!(
        judgement,
        Judgement {
            verdict: kept,
            findings: vec![JudgedFinding {
                finding: judged_critical_finding(),
                waived_by: None,
            }],
            is_kept: true,
            signature: Some(SignatureStanding::Untrusted(SignatureShortfall::Unsigned)),
            signed_index: None,
            supplied: None,
            provenance_index: None,
        }
    );
}

#[tokio::test]
async fn foreseeing_a_judgement_with_nothing_kept_answers_the_verdict_judged_now_kept_nowhere() {
    let cache = Cache::default();

    let judgement = judging(&cache, above_high(), vec![critical_finding()])
        .foresee_judgement(REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, NOW)
        .await
        .expect("every input is readable");

    assert_eq!(
        (
            refusing_rule(&judgement.verdict),
            judgement.is_kept,
            cache.kept.lock().expect("the cache is not poisoned").len()
        ),
        (Some("the-rule"), false, 0)
    );
}

/// A cache that counts every read and write it is asked for.
#[derive(Default)]
struct Watched {
    reads: Mutex<u32>,
    kept: Mutex<u32>,
}

impl VerdictCache for &Watched {
    async fn ever_judged(&self, _: &VerdictKey) -> Result<bool, VerdictCacheError> {
        Ok(false)
    }

    async fn find(&self, _: &VerdictKey) -> Result<Option<Verdict>, VerdictCacheError> {
        *self.reads.lock().expect("unpoisoned") += 1;
        Ok(None)
    }
    async fn keep(
        &self,
        kept: &Verdict,
        _: Option<OffsetDateTime>,
    ) -> Result<Verdict, VerdictCacheError> {
        *self.kept.lock().expect("unpoisoned") += 1;
        Ok(kept.clone())
    }
}

/// A cache where another judgement keeps its own verdict first.
struct KeptMeanwhile(Verdict);

impl VerdictCache for &KeptMeanwhile {
    async fn ever_judged(&self, _: &VerdictKey) -> Result<bool, VerdictCacheError> {
        Ok(false)
    }

    async fn find(&self, _: &VerdictKey) -> Result<Option<Verdict>, VerdictCacheError> {
        Ok(None)
    }
    async fn keep(
        &self,
        _: &Verdict,
        _: Option<OffsetDateTime>,
    ) -> Result<Verdict, VerdictCacheError> {
        Ok(self.0.clone())
    }
}

#[tokio::test]
async fn an_artefact_judged_twice_at_once_is_answered_the_verdict_kept() {
    let kept = Verdict::NonCompliant {
        key: key(),
        denial: Box::new(Denial::mint(
            "kept-first".to_owned(),
            "alice".to_owned(),
            NOW,
        )),
    };
    let cache = KeptMeanwhile(kept.clone());
    let judging = ArtefactJudging {
        keys: Keys,
        cache: &cache,
        compositions: Compositions::of(Some(CompositionQuality::Complete)),
        awaited: Awaited(Ok(Uncomposed::Awaited)),
        findings: Findings::matched(Ok(vec![])),
        advisory_set: AdvisorySet(Some(NOW)),
        policies: Install(above_high()),
        waivers: Register(vec![]),
        provenance: ALL_READ,
        supply: NothingSupplied,
    };
    let held = Holding {
        digest: digest(),
        repository: REPOSITORY.to_owned(),
        authority: AUTHORITY,
        is_released: false,
        aged_from: PUSHED_AT,
    };

    let alone = judging
        .judge(REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, NOW)
        .await;
    let in_a_page = judging.judge_among(&[held], NOW).await.remove(0);

    let answered = [alone, in_a_page].map(|judged| judged.expect("every input is readable"));
    assert_eq!(answered, [kept.clone(), kept]);
}

#[tokio::test]
async fn deciding_under_a_draft_neither_reads_nor_keeps_a_verdict() {
    let cache = Watched::default();
    let judging = ArtefactJudging {
        keys: Keys,
        cache: &cache,
        compositions: Compositions::of(Some(CompositionQuality::Complete)),
        awaited: Awaited(Ok(Uncomposed::Awaited)),
        findings: Findings::matched(Ok(vec![critical_finding()])),
        advisory_set: AdvisorySet(Some(NOW - Duration::hours(1))),
        policies: Install(only(Rule::SignatureRequired)),
        waivers: Register(vec![]),
        provenance: ALL_READ,
        supply: NothingSupplied,
    };

    let decision = judging
        .decide_under(
            &InheritedPolicy::new(above_high(), []),
            REPOSITORY,
            AUTHORITY,
            &digest(),
            PUSHED_AT,
            NOW,
        )
        .await
        .expect("every input is readable");

    let Decision::NonCompliant(denial) = decision else {
        panic!("the draft refuses a critical finding");
    };
    assert_eq!(
        (
            denial.rule.as_str(),
            *cache.reads.lock().expect("unpoisoned"),
            *cache.kept.lock().expect("unpoisoned")
        ),
        ("the-rule", 0, 0)
    );
}

#[tokio::test]
async fn foreseeing_a_promotion_refuses_a_non_compliant_artefact_as_promoting_would() {
    let cache = Cache::default();
    let judging = judging(&cache, above_high(), vec![critical_finding()]);

    let PromotionDecision::Refuse(refusal) = judging
        .foresee_promotion(REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, None)
        .await
    else {
        panic!("a critical finding is above high");
    };

    assert_eq!(
        (refusal.rule.as_str(), refusal.advisory.as_deref()),
        ("the-rule", Some("CVE-2026-1234"))
    );
}

#[tokio::test]
async fn foreseeing_a_promotion_keeps_no_verdict() {
    let cache = Cache::default();

    judging(&cache, above_high(), vec![critical_finding()])
        .foresee_promotion(REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, None)
        .await;

    assert!(
        cache
            .kept
            .lock()
            .expect("the cache is not poisoned")
            .is_empty()
    );
}

#[tokio::test]
async fn a_pull_judged_under_no_licence_rule_reads_no_occurrences() {
    let cache = Cache::default();
    let judging = judging(&cache, above_high(), vec![]);

    judged(&judging).await;

    assert_eq!(
        judging.compositions.occurrences_read.load(Ordering::SeqCst),
        0
    );
}

#[tokio::test]
async fn a_pull_judged_under_a_licence_rule_reads_its_occurrences() {
    let cache = Cache::default();
    let judging = judging(&cache, only(Rule::UndeterminedLicence), vec![]);

    judged(&judging).await;

    assert_eq!(
        judging.compositions.occurrences_read.load(Ordering::SeqCst),
        1
    );
}

#[tokio::test]
async fn a_verdict_is_kept_under_the_version_of_the_policy_it_was_judged_by() {
    let cache = Cache::default();
    let judging = ArtefactJudging {
        keys: Keys,
        cache: &cache,
        compositions: Compositions::of(Some(CompositionQuality::Complete)),
        awaited: Awaited(Ok(Uncomposed::Awaited)),
        findings: Findings::matched(Ok(vec![])),
        advisory_set: AdvisorySet(Some(NOW - Duration::hours(1))),
        policies: SavedMeanwhile(above_high()),
        waivers: Register(vec![]),
        provenance: ALL_READ,
        supply: NothingSupplied,
    };

    let verdict = judging
        .judge(REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, NOW)
        .await
        .expect("every input is readable");

    assert_eq!(verdict.key().policy_version, key().policy_version + 1);
}

/// The waivers in force, granted as the next waiver-set version after the verdict key read its own.
struct GrantedMeanwhile(Vec<Waiver>);

impl Waivers for GrantedMeanwhile {
    async fn current_version(&self) -> Result<i64, WaiversError> {
        unreachable!("the verdict key reads the waiver-set version")
    }
    async fn current(&self, _: OffsetDateTime) -> Result<(i64, Vec<Waiver>), WaiversError> {
        Ok((key().waiver_set_version + 1, self.0.clone()))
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

#[tokio::test]
async fn a_verdict_is_kept_under_the_version_of_the_waiver_set_it_was_judged_by() {
    let cache = Cache::default();
    let judging = ArtefactJudging {
        keys: Keys,
        cache: &cache,
        compositions: Compositions::of(Some(CompositionQuality::Complete)),
        awaited: Awaited(Ok(Uncomposed::Awaited)),
        findings: Findings::matched(Ok(vec![])),
        advisory_set: AdvisorySet(Some(NOW - Duration::hours(1))),
        policies: Install(above_high()),
        waivers: GrantedMeanwhile(vec![]),
        provenance: ALL_READ,
        supply: NothingSupplied,
    };

    let verdict = judging
        .judge(REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, NOW)
        .await
        .expect("every input is readable");

    assert_eq!(
        verdict.key().waiver_set_version,
        key().waiver_set_version + 1
    );
}

/// The key as read before an index listing the artefact landed: read again, its indexes differ.
struct IndexLandedMeanwhile;

const LANDED: &str = "the indexes once an index landed";

impl VerdictKeys for IndexLandedMeanwhile {
    async fn current(&self, _: &str, _: Uuid, _: &Digest) -> Result<VerdictKey, VerdictKeysError> {
        Ok(key())
    }

    async fn signing_indexes(
        &self,
        _: &str,
        _: Uuid,
        _: &Digest,
    ) -> Result<String, VerdictKeysError> {
        Ok(LANDED.to_owned())
    }

    async fn signing_indexes_among(
        &self,
        holdings: &[Holding],
    ) -> Result<Vec<String>, VerdictKeysError> {
        Ok(holdings.iter().map(|_| LANDED.to_owned()).collect())
    }
}

/// Trusted through the signature of an index the repository holds that lists the artefact.
struct SignedOnItsIndex;

impl ProvenanceEvidence for SignedOnItsIndex {
    async fn has_unread_attachments(
        &self,
        _: &Digest,
        _: &str,
    ) -> Result<bool, ProvenanceEvidenceError> {
        Ok(false)
    }

    async fn of(&self, _: &Digest, _: &str, _: Uuid) -> Result<Evidence, ProvenanceEvidenceError> {
        Ok(Evidence {
            signature: SignatureStanding::TrustedKey {
                fingerprint: "SHA256:index".to_owned(),
            },
            trusted_by: None,
            provenance: ProvenanceRead::Attached(Vec::new()),
            index_provenances: vec![],
            signed_index: Some(format!("sha256:{}", "cd".repeat(32))),
        })
    }
}

fn judged_on_an_index_that_landed_meanwhile(
    cache: &Cache,
) -> ArtefactJudging<
    IndexLandedMeanwhile,
    &Cache,
    Compositions,
    Awaited,
    Findings,
    AdvisorySet,
    Install,
    Register,
    SignedOnItsIndex,
    NothingSupplied,
> {
    ArtefactJudging {
        keys: IndexLandedMeanwhile,
        cache,
        compositions: Compositions::of(Some(CompositionQuality::Complete)),
        awaited: Awaited(Ok(Uncomposed::Awaited)),
        findings: Findings::matched(Ok(vec![])),
        advisory_set: AdvisorySet(Some(NOW)),
        policies: Install(only(Rule::SignatureRequired)),
        waivers: Register(vec![]),
        provenance: SignedOnItsIndex,
        supply: NothingSupplied,
    }
}

#[tokio::test]
async fn a_verdict_judged_on_an_index_that_landed_after_its_key_was_read_is_not_kept() {
    let cache = Cache::default();

    judged_on_an_index_that_landed_meanwhile(&cache)
        .judge(REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, NOW)
        .await
        .expect("every input is readable");

    assert_eq!(
        *cache.kept.lock().expect("the cache is not poisoned"),
        vec![]
    );
}

#[tokio::test]
async fn a_verdict_judged_in_a_page_on_an_index_that_landed_after_its_key_was_read_is_not_kept() {
    let cache = Cache::default();
    let held = Holding {
        digest: digest(),
        repository: REPOSITORY.to_owned(),
        authority: AUTHORITY,
        is_released: false,
        aged_from: PUSHED_AT,
    };

    judged_on_an_index_that_landed_meanwhile(&cache)
        .judge_among(&[held], NOW)
        .await
        .remove(0)
        .expect("every input is readable");

    assert_eq!(
        *cache.kept.lock().expect("the cache is not poisoned"),
        vec![]
    );
}

/// Unsigned, but signed by whom the repository trusts once the index arriving with it counts.
struct SignedOnTheIndexArriving;

impl ProvenanceEvidence for SignedOnTheIndexArriving {
    async fn has_unread_attachments(
        &self,
        _: &Digest,
        _: &str,
    ) -> Result<bool, ProvenanceEvidenceError> {
        Ok(false)
    }

    async fn of(
        &self,
        digest: &Digest,
        repository: &str,
        authority: Uuid,
    ) -> Result<Evidence, ProvenanceEvidenceError> {
        ALL_READ.of(digest, repository, authority).await
    }

    async fn of_arriving(
        &self,
        digest: &Digest,
        repository: &str,
        authority: Uuid,
        _: &Digest,
    ) -> Result<Evidence, ProvenanceEvidenceError> {
        SignedOnItsIndex.of(digest, repository, authority).await
    }
}

fn promoting_with_its_index(
    cache: &Cache,
) -> ArtefactJudging<
    Keys,
    &Cache,
    Compositions,
    Awaited,
    Findings,
    AdvisorySet,
    Install,
    Register,
    SignedOnTheIndexArriving,
    NothingSupplied,
> {
    ArtefactJudging {
        keys: Keys,
        cache,
        compositions: Compositions::of(Some(CompositionQuality::Complete)),
        awaited: Awaited(Ok(Uncomposed::Awaited)),
        findings: Findings::matched(Ok(vec![])),
        advisory_set: AdvisorySet(Some(NOW)),
        policies: Install(only(Rule::SignatureRequired)),
        waivers: Register(vec![]),
        provenance: SignedOnTheIndexArriving,
        supply: NothingSupplied,
    }
}

fn index() -> Digest {
    format!("sha256:{}", "cd".repeat(32))
        .parse()
        .expect("a well-formed digest")
}

#[tokio::test]
async fn an_image_arriving_with_an_index_signed_by_whom_the_target_trusts_is_promoted() {
    let cache = Cache::default();

    let decision = promoting_with_its_index(&cache)
        .on_promotion(REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, Some(&index()))
        .await;

    assert_eq!(decision, PromotionDecision::Promote);
}

#[tokio::test]
async fn judging_an_image_arriving_with_its_index_keeps_no_verdict() {
    let cache = Cache::default();

    promoting_with_its_index(&cache)
        .on_promotion(REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, Some(&index()))
        .await;

    assert_eq!(
        *cache.kept.lock().expect("the cache is not poisoned"),
        vec![]
    );
}

#[tokio::test]
async fn an_image_promoted_alone_counts_no_index_arriving() {
    let cache = Cache::default();

    let decision = promoting_with_its_index(&cache)
        .on_promotion(REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, None)
        .await;

    assert!(matches!(decision, PromotionDecision::Refuse(_)));
}

#[tokio::test]
async fn a_verdict_trusted_through_an_index_its_key_does_not_read_is_not_kept() {
    let cache = Cache::default();
    let judging = ArtefactJudging {
        keys: Keys,
        cache: &cache,
        compositions: Compositions::of(Some(CompositionQuality::Complete)),
        awaited: Awaited(Ok(Uncomposed::Awaited)),
        findings: Findings::matched(Ok(vec![])),
        advisory_set: AdvisorySet(Some(NOW)),
        policies: Install(only(Rule::SignatureRequired)),
        waivers: Register(vec![]),
        provenance: SignedOnItsIndex,
        supply: NothingSupplied,
    };

    judging
        .judge(REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, NOW)
        .await
        .expect("every input is readable");

    assert_eq!(
        *cache.kept.lock().expect("the cache is not poisoned"),
        vec![]
    );
}

const SBOM: &str = "sha256:7777777777777777777777777777777777777777777777777777777777777777";

/// A signed SBOM standing in, holding a critical finding, read in advisory set 9; counts the asks.
struct StandsIn {
    stand_in: Option<StandIn>,
    asked: AtomicUsize,
}

impl StandsIn {
    fn nothing() -> Self {
        Self {
            stand_in: None,
            asked: AtomicUsize::new(0),
        }
    }

    fn holding(findings: Vec<PublishedFinding>) -> Self {
        Self {
            stand_in: Some(StandIn {
                supplied: SuppliedComposition {
                    sbom: SBOM.to_owned(),
                    signer: SupplySigner::Key {
                        fingerprint: "SHA256:abcdef".to_owned(),
                    },
                    components: 2,
                    uncompared: 0,
                },
                findings,
                advisory_set: 9,
            }),
            asked: AtomicUsize::new(0),
        }
    }

    fn times_asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}

impl SignedSupply for &StandsIn {
    async fn stand_in(
        &self,
        _: &Digest,
        _: Uuid,
        _: Claiming,
    ) -> Result<Option<StandIn>, SignedSupplyError> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        Ok(self.stand_in.clone())
    }
}

fn unknown() -> CompositionQuality {
    CompositionQuality::Unknown {
        reason: UnknownReason::NoPackageDatabase,
    }
}

fn accepting_signed_supply() -> Policy {
    Policy::new(vec![
        AuthoredRule {
            id: "known-composition".to_owned(),
            author: "alice".to_owned(),
            modified_at: datetime!(2026-12-01 09:00 UTC),
            disabled_for: vec![],
            rule: Rule::CompositionQuality {
                refuses_partial: false,
                accepts_signed_supply: true,
            },
        },
        AuthoredRule {
            id: "no-critical".to_owned(),
            author: "alice".to_owned(),
            modified_at: datetime!(2026-12-01 09:00 UTC),
            disabled_for: vec![],
            rule: Rule::SeverityThreshold {
                minimum: Severity::Critical,
            },
        },
    ])
    .expect("distinct rules")
}

fn with_a_licence_rule(policy: Policy) -> Policy {
    let mut rules = policy.rules().to_vec();
    rules.push(AuthoredRule {
        id: "licensed".to_owned(),
        author: "alice".to_owned(),
        modified_at: datetime!(2026-12-01 09:00 UTC),
        disabled_for: vec![],
        rule: Rule::UndeterminedLicence,
    });
    Policy::new(rules).expect("distinct rules")
}

/// An artefact of `composition`, judged by `policy`, with `supply` standing in where it may.
fn judged_with_supply<'a>(
    cache: &'a Cache,
    composition: CompositionQuality,
    policy: Policy,
    supply: &'a StandsIn,
) -> impl JudgeArtefact + 'a {
    ArtefactJudging {
        keys: Keys,
        cache,
        compositions: Compositions::of(Some(composition)),
        awaited: Awaited(Ok(Uncomposed::Awaited)),
        findings: Findings::matched(Ok(vec![])),
        advisory_set: AdvisorySet(Some(NOW - Duration::hours(1))),
        policies: Install(policy),
        waivers: Register(vec![]),
        provenance: ALL_READ,
        supply,
    }
}

async fn judged_on(judging: impl JudgeArtefact) -> Verdict {
    judging
        .judge(REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, NOW)
        .await
        .expect("the inputs are readable")
}

#[tokio::test]
async fn an_artefact_vauban_could_not_read_is_judged_on_the_signed_sbom_its_policy_accepts() {
    let cache = Cache::default();
    let supply = StandsIn::holding(vec![critical_finding()]);

    let verdict = judged_on(judged_with_supply(
        &cache,
        unknown(),
        accepting_signed_supply(),
        &supply,
    ))
    .await;

    assert_eq!(refusing_rule(&verdict), Some("no-critical"));
}

#[tokio::test]
async fn a_verdict_judged_on_a_signed_sbom_is_kept_as_judged_on_its_claims() {
    let cache = Cache::default();
    let supply = StandsIn::holding(vec![]);

    judged_on(judged_with_supply(
        &cache,
        unknown(),
        accepting_signed_supply(),
        &supply,
    ))
    .await;

    assert_eq!(*cache.kept_on_claims.lock().expect("not poisoned"), [true]);
}

#[tokio::test]
async fn a_verdict_judged_on_a_signed_sbom_is_judged_in_the_advisory_set_its_claims_were_read_in() {
    let cache = Cache::default();
    let supply = StandsIn::holding(vec![]);

    let verdict = judged_on(judged_with_supply(
        &cache,
        unknown(),
        accepting_signed_supply(),
        &supply,
    ))
    .await;

    assert_eq!(verdict.key().advisory_set_version, 9);
}

#[tokio::test]
async fn no_signed_sbom_is_asked_for_where_the_policy_accepts_none() {
    let cache = Cache::default();
    let supply = StandsIn::holding(vec![]);

    judged_on(judged_with_supply(
        &cache,
        unknown(),
        only(Rule::CompositionQuality {
            refuses_partial: false,
            accepts_signed_supply: false,
        }),
        &supply,
    ))
    .await;

    assert_eq!(supply.times_asked(), 0);
}

#[tokio::test]
async fn no_signed_sbom_is_asked_for_in_a_repository_its_composition_rule_is_disabled_for() {
    let cache = Cache::default();
    let supply = StandsIn::holding(vec![]);
    let mut rules = accepting_signed_supply().rules().to_vec();
    rules[0].disabled_for = vec![REPOSITORY.to_owned()];
    let disabled_here = Policy::new(rules).expect("distinct rules");

    judged_on(judged_with_supply(
        &cache,
        unknown(),
        disabled_here,
        &supply,
    ))
    .await;

    assert_eq!(supply.times_asked(), 0);
}

#[tokio::test]
async fn no_signed_sbom_is_asked_for_an_artefact_whose_composition_is_known() {
    let cache = Cache::default();
    let supply = StandsIn::holding(vec![]);

    judged_on(judged_with_supply(
        &cache,
        CompositionQuality::Complete,
        accepting_signed_supply(),
        &supply,
    ))
    .await;

    assert_eq!(supply.times_asked(), 0);
}

#[tokio::test]
async fn an_artefact_judged_by_a_licence_rule_is_judged_on_no_signed_sbom() {
    let cache = Cache::default();
    let supply = StandsIn::holding(vec![]);

    let verdict = judged_on(judged_with_supply(
        &cache,
        unknown(),
        with_a_licence_rule(accepting_signed_supply()),
        &supply,
    ))
    .await;

    assert_eq!(refusing_rule(&verdict), Some("known-composition"));
}

#[tokio::test]
async fn an_artefact_judged_by_a_licence_rule_is_refused_naming_the_signed_sbom_that_states_no_licence()
 {
    let cache = Cache::default();
    let supply = StandsIn::holding(vec![]);

    let verdict = judged_on(judged_with_supply(
        &cache,
        unknown(),
        with_a_licence_rule(accepting_signed_supply()),
        &supply,
    ))
    .await;

    let Verdict::NonCompliant { denial, .. } = verdict else {
        panic!("refused");
    };
    assert!(matches!(
        denial.supplied,
        Some(SupplyStanding::LicencesUnstated(_))
    ));
}

/// Refused for want of provenance on an index the repository holds that lists the artefact.
struct UnattestedOnItsIndex;

impl ProvenanceEvidence for UnattestedOnItsIndex {
    async fn has_unread_attachments(
        &self,
        _: &Digest,
        _: &str,
    ) -> Result<bool, ProvenanceEvidenceError> {
        Ok(false)
    }

    async fn of(
        &self,
        digest: &Digest,
        repository: &str,
        authority: Uuid,
    ) -> Result<Evidence, ProvenanceEvidenceError> {
        Ok(Evidence {
            index_provenances: vec![IndexProvenances {
                index: index().to_string(),
                provenance: ProvenanceRead::Attached(Vec::new()),
            }],
            ..ALL_READ.of(digest, repository, authority).await?
        })
    }
}

#[tokio::test]
async fn a_refusal_judged_on_an_index_its_key_does_not_read_is_not_kept() {
    let cache = Cache::default();
    let judging = ArtefactJudging {
        keys: Keys,
        cache: &cache,
        compositions: Compositions::of(Some(CompositionQuality::Complete)),
        awaited: Awaited(Ok(Uncomposed::Awaited)),
        findings: Findings::matched(Ok(vec![])),
        advisory_set: AdvisorySet(Some(NOW)),
        policies: Install(only(Rule::ProvenanceRequired {
            builder: None,
            source: None,
        })),
        waivers: Register(vec![]),
        provenance: UnattestedOnItsIndex,
        supply: NothingSupplied,
    };

    let verdict = judging
        .judge(REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, NOW)
        .await
        .expect("every input is readable");

    let kept = cache.kept.lock().expect("the cache is not poisoned");
    assert_eq!(
        (matches!(verdict, Verdict::NonCompliant { .. }), kept.len()),
        (true, 0)
    );
}

#[tokio::test]
async fn a_waiver_of_a_cve_clears_what_the_claims_of_a_signed_sbom_find_coming_from_it() {
    let cache = Cache::default();
    let supply = StandsIn::holding(vec![PublishedFinding {
        advisory: COMING_FROM_IT.to_owned(),
        ..critical_finding()
    }]);
    let judging = ArtefactJudging {
        keys: Keys,
        cache: &cache,
        compositions: Compositions::of(Some(unknown())),
        awaited: Awaited(Ok(Uncomposed::Awaited)),
        findings: Findings::matched(Ok(vec![])),
        advisory_set: AdvisorySet(Some(NOW - Duration::hours(1))),
        policies: Install(accepting_signed_supply()),
        waivers: Register(vec![granted_on(AUTHORITY, this_repository())]),
        provenance: ALL_READ,
        supply: &supply,
    };

    let verdict = judged_on(judging).await;

    assert!(matches!(verdict, Verdict::Compliant { .. }), "{verdict:?}");
}

/// The judging of a chart, `supply` standing in where it may, under the default policy.
fn of_a_chart(cache: &Cache, supply: &StandsIn) -> impl JudgeArtefact + DecideUnderDraft {
    ArtefactJudging {
        compositions: Compositions::of(None),
        awaited: Awaited(Ok(Uncomposed::Never)),
        keys: Keys,
        cache,
        findings: Findings::matched(Ok(vec![])),
        advisory_set: AdvisorySet(Some(NOW - Duration::hours(1))),
        policies: Install(Policy::default()),
        waivers: Register(vec![]),
        provenance: ALL_READ,
        supply,
    }
}

async fn chart_judged_with(supply: &StandsIn) -> Verdict {
    judged_on(of_a_chart(&Cache::default(), supply)).await
}

#[tokio::test]
async fn a_chart_no_sbom_is_supplied_for_is_refused_under_the_default_policy() {
    let verdict = chart_judged_with(&StandsIn::nothing()).await;
    assert_eq!(refusing_rule(&verdict), Some("known-components"));
}

#[tokio::test]
async fn a_chart_a_signed_sbom_stands_in_for_is_compliant_under_the_default_policy() {
    let verdict = chart_judged_with(&StandsIn::holding(vec![])).await;
    assert!(matches!(verdict, Verdict::Compliant { .. }), "{verdict:?}");
}

#[tokio::test]
async fn a_draft_requiring_known_components_foresees_the_charts_it_would_refuse() {
    let (cache, nothing) = (Cache::default(), StandsIn::nothing());
    let draft = InheritedPolicy::new(only(Rule::ComponentsKnown), []);

    let decision = of_a_chart(&cache, &nothing)
        .decide_under(&draft, REPOSITORY, AUTHORITY, &digest(), PUSHED_AT, NOW)
        .await
        .expect("every input is readable");

    let Decision::NonCompliant(denial) = decision else {
        panic!("the draft refuses a chart no SBOM is supplied for: {decision:?}");
    };
    assert_eq!(denial.refusal_kind(), Some(RefusalKind::Components));
}

#[tokio::test]
async fn no_signed_sbom_stands_in_for_an_image_index() {
    let cache = Cache::default();
    let supply = StandsIn::holding(vec![]);
    let judging = ArtefactJudging {
        keys: Keys,
        cache: &cache,
        compositions: Compositions::of(None),
        awaited: Awaited(Ok(Uncomposed::Listing)),
        findings: Findings::matched(Ok(vec![])),
        advisory_set: AdvisorySet(Some(NOW - Duration::hours(1))),
        policies: Install(accepting_signed_supply()),
        waivers: Register(vec![]),
        provenance: ALL_READ,
        supply: &supply,
    };

    let verdict = judged_on(judging).await;

    assert_eq!(
        (
            matches!(verdict, Verdict::Unevaluable { .. }),
            supply.times_asked()
        ),
        (true, 0),
        "{verdict:?}"
    );
}
