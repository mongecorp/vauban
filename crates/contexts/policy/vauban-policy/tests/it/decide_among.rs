//! A page of holdings decided under a draft at once: each decided as it would be alone, from
//! inputs read once for the page.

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
    AdvisoryRecords, AdvisorySetUnavailable, ArtefactFindings, BaseScore, CurrentAdvisorySet,
    FindingsUnavailable, NamedRecord, PublishedFinding,
};
use vauban_policy::application::ArtefactJudging;
use vauban_policy::application::port::{
    DecideUnderDraft, Evidence, InheritedPolicies, PoliciesError, ProvenanceEvidence,
    ProvenanceEvidenceError, VerdictCache, VerdictCacheError, VerdictKeys, VerdictKeysError,
    Waivers, WaiversError,
};
use vauban_policy::domain::{
    AuthoredRule, Decision, DenialRef, InheritedPolicy, Policy, Rule, Severity, Verdict,
    VerdictKey, Waiver, WaiverRequest, WaiverScope,
};
use vauban_policy::infrastructure::NothingSupplied;
use vauban_provenance::contract::ProvenanceRead;
use vauban_registry::contract::Holding;
use vauban_storage::contract::Digest;

const NOW: OffsetDateTime = datetime!(2026-12-06 12:00 UTC);
const PUSHED_AT: OffsetDateTime = datetime!(2026-12-05 12:00 UTC);
const ADVISORY_SET: i64 = 7;
const OPENSSL: &str = "pkg:deb/debian/openssl@3.0.9-1?distro=debian-12";
const TEAM: Uuid = Uuid::from_u128(42);
const OTHERS: Uuid = Uuid::from_u128(43);
const NEVER: &str = "deciding under a draft reads its inputs, never writes them";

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
        aged_from: PUSHED_AT,
    }
}

fn critical() -> PublishedFinding {
    PublishedFinding {
        advisory: "CVE-2026-1234".to_owned(),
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

/// How often each input was read, by name.
#[derive(Default)]
struct Reads(Mutex<HashMap<&'static str, usize>>);

impl Reads {
    fn count(&self, input: &'static str) {
        *self
            .0
            .lock()
            .expect("not poisoned")
            .entry(input)
            .or_default() += 1;
    }

    fn of(&self, input: &str) -> usize {
        self.0
            .lock()
            .expect("not poisoned")
            .get(input)
            .copied()
            .unwrap_or(0)
    }
}

/// What composition and matching recorded of each artefact, by digest; and every read counted.
#[derive(Default)]
struct Corpus {
    qualities: HashMap<String, CompositionQuality>,
    findings: HashMap<String, Vec<PublishedFinding>>,
    reads: Reads,
}

impl Corpus {
    fn recorded_among(&self, digests: &[String], kept: impl Fn(&str) -> bool) -> Vec<String> {
        digests.iter().filter(|d| kept(d)).cloned().collect()
    }
}

impl ArtefactCompositions for &Corpus {
    async fn quality(&self, digest: &str) -> Result<Option<CompositionQuality>, ReadModelError> {
        self.reads.count("quality");
        Ok(self.qualities.get(digest).cloned())
    }
    async fn occurrences(&self, _: &str) -> Result<Vec<Occurrence>, ReadModelError> {
        self.reads.count("occurrences");
        Ok(vec![])
    }
    async fn facts_version(&self, _: &str) -> Result<i64, ReadModelError> {
        unreachable!("a draft is decided without a verdict key")
    }
    async fn quality_among(
        &self,
        digests: &[String],
    ) -> Result<HashMap<String, CompositionQuality>, ReadModelError> {
        self.reads.count("quality_among");
        Ok(self
            .recorded_among(digests, |d| self.qualities.contains_key(d))
            .into_iter()
            .map(|d| (d.clone(), self.qualities[&d].clone()))
            .collect())
    }
    async fn occurrences_among(
        &self,
        _: &[String],
    ) -> Result<HashMap<String, Vec<Occurrence>>, ReadModelError> {
        self.reads.count("occurrences_among");
        Ok(HashMap::new())
    }
}

impl ArtefactFindings for &Corpus {
    async fn of(&self, digest: &str) -> Result<Vec<PublishedFinding>, FindingsUnavailable> {
        self.reads.count("findings");
        Ok(self.findings.get(digest).cloned().unwrap_or_default())
    }
    async fn of_among(
        &self,
        digests: &[String],
    ) -> Result<HashMap<String, Vec<PublishedFinding>>, FindingsUnavailable> {
        self.reads.count("findings_among");
        Ok(self
            .recorded_among(digests, |d| self.findings.contains_key(d))
            .into_iter()
            .map(|d| (d.clone(), self.findings[&d].clone()))
            .collect())
    }

    async fn matching_of(
        &self,
        _: &str,
    ) -> Result<vauban_intel::contract::Matching, FindingsUnavailable> {
        self.reads.count("matching_of");
        Ok(vauban_intel::contract::Matching::Settled)
    }

    async fn matching_among(
        &self,
        _: &[String],
    ) -> Result<HashMap<String, vauban_intel::contract::Matching>, FindingsUnavailable> {
        unreachable!("a draft is decided on what was found so far")
    }
}

impl AdvisoryRecords for &Corpus {
    async fn named(&self, _: &str) -> Result<Vec<NamedRecord>, FindingsUnavailable> {
        unreachable!("only a waiver to grant names an advisory")
    }

    async fn recorded(&self, _: &[String]) -> Result<Vec<NamedRecord>, FindingsUnavailable> {
        Ok(Vec::new())
    }
}

impl CurrentAdvisorySet for &Corpus {
    async fn version(&self) -> Result<i64, AdvisorySetUnavailable> {
        self.reads.count("advisory_set");
        Ok(ADVISORY_SET)
    }
    async fn refreshed_at(&self) -> Result<Option<OffsetDateTime>, AdvisorySetUnavailable> {
        self.reads.count("refreshed_at");
        Ok(Some(NOW - Duration::hours(1)))
    }
}

/// The verdict key a pull would read, of which a draft's decision needs the advisory set alone.
impl VerdictKeys for &Corpus {
    async fn current(
        &self,
        repository: &str,
        _: uuid::Uuid,
        digest: &Digest,
    ) -> Result<VerdictKey, VerdictKeysError> {
        self.reads.count("key");
        Ok(VerdictKey {
            repository: repository.to_owned(),
            artefact_digest: digest.to_string(),
            artefact_facts_version: 1,
            matched_facts_version: 0,
            provenance_revision: 0,
            policy_version: 1,
            advisory_set_version: ADVISORY_SET,
            waiver_set_version: 1,
            signing_indexes: String::new(),
        })
    }
}

struct Untouched;

impl VerdictCache for Untouched {
    async fn ever_judged(&self, _: &VerdictKey) -> Result<bool, VerdictCacheError> {
        Ok(false)
    }

    async fn find(&self, _: &VerdictKey) -> Result<Option<Verdict>, VerdictCacheError> {
        unreachable!("a draft's decision is never cached")
    }
    async fn keep(
        &self,
        _: &Verdict,
        _: Option<OffsetDateTime>,
    ) -> Result<Verdict, VerdictCacheError> {
        unreachable!("{NEVER}")
    }
}

impl InheritedPolicies for Untouched {
    async fn current(&self) -> Result<(i64, InheritedPolicy), PoliciesError> {
        unreachable!("the draft is the policy decided under")
    }
}

/// The waivers in force: one on the team's authority, covering OpenSSL's finding.
struct InForce<'a>(&'a Reads);

impl Waivers for InForce<'_> {
    async fn current_version(&self) -> Result<i64, WaiversError> {
        unreachable!("a draft is decided without a verdict key")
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
    async fn current(&self, _: OffsetDateTime) -> Result<(i64, Vec<Waiver>), WaiversError> {
        unreachable!("only judging reads the waivers with their version")
    }
    async fn live(&self, _: OffsetDateTime) -> Result<Vec<Waiver>, WaiversError> {
        self.0.count("waivers");
        let waiver = Waiver::grant(
            WaiverRequest {
                advisory: "CVE-2026-1234".to_owned(),
                scope: WaiverScope::Component {
                    component: OPENSSL.to_owned(),
                },
                authority: TEAM,
                justification: "Not reachable from the service".to_owned(),
                expires_at: NOW + Duration::days(7),
            },
            NOW - Duration::days(1),
        )
        .expect("a justified waiver within the cap");
        Ok(vec![waiver])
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

struct Unsigned;

impl ProvenanceEvidence for Unsigned {
    async fn has_unread_attachments(
        &self,
        _: &Digest,
        _: &str,
    ) -> Result<bool, ProvenanceEvidenceError> {
        Ok(false)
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

/// Why every artefact without a composition has none.
struct Uncomposable(Uncomposed);

impl AwaitedCompositions for Uncomposable {
    async fn why_uncomposed(&self, _: &Digest) -> Result<Uncomposed, ReadModelError> {
        Ok(self.0)
    }
}

type Judging<'a> = ArtefactJudging<
    &'a Corpus,
    Untouched,
    &'a Corpus,
    Uncomposable,
    &'a Corpus,
    &'a Corpus,
    Untouched,
    InForce<'a>,
    Unsigned,
    NothingSupplied,
>;

/// Judging the corpus, whose artefacts without a composition are image indexes.
fn judging(corpus: &Corpus) -> Judging<'_> {
    judging_where_uncomposed(corpus, Uncomposed::Listing)
}

fn judging_where_uncomposed(corpus: &Corpus, uncomposed: Uncomposed) -> Judging<'_> {
    ArtefactJudging {
        keys: corpus,
        cache: Untouched,
        compositions: corpus,
        awaited: Uncomposable(uncomposed),
        findings: corpus,
        advisory_set: corpus,
        policies: Untouched,
        waivers: InForce(&corpus.reads),
        provenance: Unsigned,
        supply: NothingSupplied,
    }
}

/// `rules`, as the declared repositories `team` and `others` inherit them.
fn inherited(rules: Vec<AuthoredRule>) -> InheritedPolicy {
    let policy = Policy::new(rules).expect("rules of distinct names");
    InheritedPolicy::new(
        policy,
        [(TEAM, "team".to_owned()), (OTHERS, "others".to_owned())],
    )
}

/// Refuses anything high or worse.
fn draft() -> InheritedPolicy {
    inherited(vec![AuthoredRule {
        id: "no-high".to_owned(),
        author: "alice".to_owned(),
        modified_at: datetime!(2026-12-01 09:00 UTC),
        disabled_for: vec![],
        rule: Rule::SeverityThreshold {
            minimum: Severity::High,
        },
    }])
}

/// The same, except in the declared repository `others`.
fn draft_disabled_for_the_others() -> InheritedPolicy {
    let draft = draft();
    let rules = draft.policy().rules().iter().cloned();
    let rules = rules.map(|rule| AuthoredRule {
        disabled_for: vec!["others".to_owned()],
        ..rule
    });
    inherited(rules.collect())
}

/// Refuses anything high or worse, and any licence it cannot read.
fn draft_with_a_licence_rule() -> InheritedPolicy {
    inherited(vec![
        AuthoredRule {
            id: "no-high".to_owned(),
            author: "alice".to_owned(),
            modified_at: datetime!(2026-12-01 09:00 UTC),
            disabled_for: vec![],
            rule: Rule::SeverityThreshold {
                minimum: Severity::High,
            },
        },
        AuthoredRule {
            id: "licence-known".to_owned(),
            author: "alice".to_owned(),
            modified_at: datetime!(2026-12-01 09:00 UTC),
            disabled_for: vec![],
            rule: Rule::UndeterminedLicence,
        },
    ])
}

/// Complete with a critical finding (`a`), partial (`b`), never composed (`c`), complete with
/// the waived finding (`d`).
fn a_mixed_corpus() -> Corpus {
    let complete = CompositionQuality::Complete;
    Corpus {
        qualities: HashMap::from([
            (digest('a').to_string(), complete.clone()),
            (
                digest('b').to_string(),
                CompositionQuality::Partial {
                    reasons: vec![PartialReason {
                        path: "/var/lib/rpm/rpmdb.sqlite".to_owned(),
                        detail: "truncated".to_owned(),
                    }],
                },
            ),
            (digest('d').to_string(), complete),
        ]),
        findings: HashMap::from([
            (digest('a').to_string(), vec![critical()]),
            (digest('d').to_string(), vec![critical()]),
        ]),
        reads: Reads::default(),
    }
}

/// Every kind once, `d` held where its waiver's authority holds and where it does not, and `a`
/// held twice.
fn a_mixed_page() -> Vec<Holding> {
    vec![
        held('a', "team/app", TEAM),
        held('b', "team/app", TEAM),
        held('c', "team/app", TEAM),
        held('d', "team/app", TEAM),
        held('d', "others/app", OTHERS),
        held('a', "others/app", OTHERS),
    ]
}

/// A decision with its denial's reference set aside: each refusal mints one of its own.
fn unreferenced(decisions: Vec<Decision>) -> Vec<Decision> {
    decisions
        .into_iter()
        .map(|decision| match decision {
            Decision::NonCompliant(mut denial) => {
                denial.reference = DenialRef::from_kept(String::new());
                Decision::NonCompliant(denial)
            }
            other => other,
        })
        .collect()
}

#[tokio::test]
async fn each_holding_of_a_page_is_decided_as_it_would_be_alone() {
    let corpus = a_mixed_corpus();
    let judging = judging(&corpus);
    let page = a_mixed_page();
    let mut alone = Vec::new();
    for holding in &page {
        alone.push(
            judging
                .decide_under(
                    &draft(),
                    &holding.repository,
                    holding.authority,
                    &holding.digest,
                    holding.aged_from,
                    NOW,
                )
                .await
                .expect("every input is readable"),
        );
    }

    let together = judging
        .decide_among(&draft(), &page, NOW)
        .await
        .expect("every input is readable");

    assert_eq!(unreferenced(together), unreferenced(alone));
}

#[tokio::test]
async fn the_page_tells_the_waived_finding_from_the_one_waived_under_another_authority() {
    let corpus = a_mixed_corpus();

    let decided = judging(&corpus)
        .decide_among(&draft(), &a_mixed_page(), NOW)
        .await
        .expect("every input is readable");

    assert_eq!(
        (
            matches!(decided[3], Decision::Compliant),
            matches!(decided[4], Decision::NonCompliant(_))
        ),
        (true, true)
    );
}

#[tokio::test]
async fn a_page_reads_each_input_once_however_many_holdings_it_has() {
    let corpus = a_mixed_corpus();
    let page: Vec<Holding> = a_mixed_page().into_iter().cycle().take(60).collect();

    judging(&corpus)
        .decide_among(&draft_with_a_licence_rule(), &page, NOW)
        .await
        .expect("every input is readable");

    let reads = [
        "key",
        "quality",
        "occurrences",
        "findings",
        "quality_among",
        "occurrences_among",
        "findings_among",
        "advisory_set",
        "refreshed_at",
        "waivers",
    ]
    .map(|input| (input, corpus.reads.of(input)));
    assert_eq!(
        reads,
        [
            ("key", 0),
            ("quality", 0),
            ("occurrences", 0),
            ("findings", 0),
            ("quality_among", 1),
            ("occurrences_among", 1),
            ("findings_among", 1),
            ("advisory_set", 1),
            ("refreshed_at", 1),
            ("waivers", 1),
        ]
    );
}

#[tokio::test]
async fn a_draft_without_a_licence_rule_reads_no_occurrences() {
    let corpus = a_mixed_corpus();

    judging(&corpus)
        .decide_among(&draft(), &a_mixed_page(), NOW)
        .await
        .expect("every input is readable");

    assert_eq!(
        (
            corpus.reads.of("occurrences"),
            corpus.reads.of("occurrences_among")
        ),
        (0, 0)
    );
}

/// Refuses anything scored 9.0 or above.
fn draft_with_a_score_rule() -> InheritedPolicy {
    inherited(vec![AuthoredRule {
        id: "below-nine".to_owned(),
        author: "alice".to_owned(),
        modified_at: datetime!(2026-12-01 09:00 UTC),
        disabled_for: vec![],
        rule: Rule::ScoreThreshold { minimum: 9.0 },
    }])
}

#[tokio::test]
async fn a_draft_with_a_score_rule_refuses_a_holding_with_a_finding_at_its_minimum() {
    let scored = PublishedFinding {
        scoring: Scoring::read(BaseScore::new(9.8)),
        ..critical()
    };
    let corpus = Corpus {
        qualities: HashMap::from([(digest('a').to_string(), CompositionQuality::Complete)]),
        findings: HashMap::from([(digest('a').to_string(), vec![scored])]),
        reads: Reads::default(),
    };

    let decided = judging(&corpus)
        .decide_among(
            &draft_with_a_score_rule(),
            &[held('a', "others/app", OTHERS)],
            NOW,
        )
        .await
        .expect("every input is readable");

    assert!(matches!(decided[..], [Decision::NonCompliant(_)]));
}

#[tokio::test]
async fn a_draft_with_a_score_rule_serves_a_holding_whose_findings_score_below_its_minimum() {
    let scored = PublishedFinding {
        scoring: Scoring::read(BaseScore::new(5.4)),
        ..critical()
    };
    let corpus = Corpus {
        qualities: HashMap::from([(digest('a').to_string(), CompositionQuality::Complete)]),
        findings: HashMap::from([(digest('a').to_string(), vec![scored])]),
        reads: Reads::default(),
    };

    let decided = judging(&corpus)
        .decide_among(
            &draft_with_a_score_rule(),
            &[held('a', "others/app", OTHERS)],
            NOW,
        )
        .await
        .expect("every input is readable");

    assert!(matches!(decided[..], [Decision::Compliant]));
}

#[tokio::test]
async fn a_draft_s_rule_disabled_for_a_declared_repository_refuses_nothing_reached_under_it() {
    let corpus = a_mixed_corpus();
    let judging = judging(&corpus);
    let page = [held('a', "others/app", OTHERS)];
    let mut decided = Vec::new();

    for draft in [draft(), draft_disabled_for_the_others()] {
        let decision = judging.decide_among(&draft, &page, NOW).await;
        decided.extend(decision.expect("every input is readable"));
    }

    assert!(
        matches!(
            decided[..],
            [Decision::NonCompliant(_), Decision::Compliant]
        ),
        "{decided:?}"
    );
}

/// Refuses anything no signer the repository trusts has signed.
fn draft_requiring_a_signature() -> InheritedPolicy {
    inherited(vec![AuthoredRule {
        id: "signed".to_owned(),
        author: "alice".to_owned(),
        modified_at: datetime!(2026-12-01 09:00 UTC),
        disabled_for: vec![],
        rule: Rule::SignatureRequired,
    }])
}

#[tokio::test]
async fn a_draft_requiring_a_signature_refuses_an_unsigned_artefact_of_a_type_nothing_composes() {
    let corpus = a_mixed_corpus();
    let judging = judging_where_uncomposed(&corpus, Uncomposed::Never);

    let decided = judging
        .decide_among(
            &draft_requiring_a_signature(),
            &[held('c', "team/app", TEAM)],
            NOW,
        )
        .await
        .expect("every input is readable");

    assert!(
        matches!(decided[..], [Decision::NonCompliant(_)]),
        "{decided:?}"
    );
}

#[tokio::test]
async fn a_draft_requiring_a_signature_counts_an_image_index_as_unevaluable() {
    let corpus = a_mixed_corpus();
    let judging = judging(&corpus);

    let decided = judging
        .decide_among(
            &draft_requiring_a_signature(),
            &[held('c', "team/app", TEAM)],
            NOW,
        )
        .await
        .expect("every input is readable");

    assert!(
        matches!(decided[..], [Decision::Unevaluable(_)]),
        "{decided:?}"
    );
}
