use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use time::OffsetDateTime;
use time::macros::datetime;
use uuid::Uuid;
use vauban_policy::application::port::{
    ArtefactEvaluation, EvaluationProgress, JudgeArtefact, VerdictCache, VerdictCacheError,
    VerdictKeys, VerdictKeysError,
};
use vauban_policy::application::{HourlyPulls, JudgingError, PullEnforcement, PullLimits};
use vauban_policy::domain::{Denial, UnevaluableReason, Verdict, VerdictKey};
use vauban_policy_contract::{
    Enforcement, EvaluationStep, PullDecision, PulledArtefact, RefusalKind,
};
use vauban_provenance::contract::SignatureShortfall;
use vauban_storage::contract::Digest;

const REPOSITORY: &str = "team/app";
const AUTHORITY: Uuid = Uuid::from_u128(7);
const PUSHED_AT: OffsetDateTime = datetime!(2026-12-01 08:00 UTC);
const TIMEOUT: Duration = Duration::from_millis(50);

fn digest() -> Digest {
    format!("sha256:{}", "ab".repeat(32))
        .parse()
        .expect("a well-formed digest")
}

fn key() -> VerdictKey {
    VerdictKey {
        repository: "team/app".to_owned(),
        artefact_digest: format!("sha256:{}", "ab".repeat(32)),
        artefact_facts_version: 1,
        matched_facts_version: 0,
        provenance_revision: 0,
        policy_version: 1,
        advisory_set_version: 1,
        waiver_set_version: 1,
        signing_indexes: String::new(),
    }
}

/// Resolves every artefact to [`key`], or fails.
enum Keys {
    Resolved,
    Unavailable,
}

impl VerdictKeys for Keys {
    async fn current(
        &self,
        _: &str,
        _: uuid::Uuid,
        _: &Digest,
    ) -> Result<VerdictKey, VerdictKeysError> {
        match self {
            Keys::Resolved => Ok(key()),
            Keys::Unavailable => Err(VerdictKeysError::Unavailable("down".into())),
        }
    }
}

/// Holds at most one verdict under its key, fails when told to, and remembers whether anything was
/// kept.
#[derive(Default)]
struct Cache {
    verdict: Option<Verdict>,
    is_unavailable: bool,
    kept: Mutex<Vec<Verdict>>,
}

impl Cache {
    fn holding(verdict: Verdict) -> Self {
        Self {
            verdict: Some(verdict),
            ..Self::default()
        }
    }

    fn unavailable() -> Self {
        Self {
            is_unavailable: true,
            ..Self::default()
        }
    }
}

impl VerdictCache for Cache {
    async fn ever_judged(&self, _: &VerdictKey) -> Result<bool, VerdictCacheError> {
        Ok(false)
    }

    async fn find(&self, key: &VerdictKey) -> Result<Option<Verdict>, VerdictCacheError> {
        if self.is_unavailable {
            return Err(VerdictCacheError::Unavailable("down".into()));
        }
        let kept = self
            .kept
            .lock()
            .expect("the cache is not poisoned")
            .last()
            .cloned();
        Ok(kept
            .or_else(|| self.verdict.clone())
            .filter(|verdict| verdict.key() == key))
    }

    async fn keep(
        &self,
        verdict: &Verdict,
        _: Option<OffsetDateTime>,
    ) -> Result<Verdict, VerdictCacheError> {
        self.kept
            .lock()
            .expect("the cache is not poisoned")
            .push(verdict.clone());
        Ok(verdict.clone())
    }
}

fn denial() -> Denial {
    Denial::mint(
        "no-critical".to_owned(),
        "alice".to_owned(),
        datetime!(2026-12-01 09:00 UTC),
    )
}

/// Judges as told on a miss, keeps what it judged where told, and counts how often it was asked.
enum Judgement {
    Gives(Verdict),
    TakesLongerThanTheTimeout,
    CannotReadItsInputs,
}

struct Judge {
    judgement: Judgement,
    keeping_in: Option<Arc<Cache>>,
    asked: AtomicUsize,
    /// Whether what is still to be read may meet every rule refusing the artefact.
    has_unread: bool,
}

impl Judge {
    fn new(judgement: Judgement) -> Arc<Self> {
        Arc::new(Self {
            judgement,
            keeping_in: None,
            asked: AtomicUsize::new(0),
            has_unread: false,
        })
    }

    fn keeping_in(cache: &Arc<Cache>, judgement: Judgement) -> Arc<Self> {
        Arc::new(Self {
            judgement,
            keeping_in: Some(Arc::clone(cache)),
            asked: AtomicUsize::new(0),
            has_unread: false,
        })
    }

    /// Judges as told, once what is still to be read is of a kind the refusal it keeps judges.
    fn reading_what_may_meet_its_refusal(judgement: Judgement) -> Arc<Self> {
        Arc::new(Self {
            judgement,
            keeping_in: None,
            asked: AtomicUsize::new(0),
            has_unread: true,
        })
    }

    fn unused() -> Arc<Self> {
        Self::new(Judgement::CannotReadItsInputs)
    }

    async fn kept(&self, verdict: Verdict) -> Result<Verdict, JudgingError> {
        if let Some(cache) = &self.keeping_in {
            cache
                .keep(&verdict, None)
                .await
                .map_err(|error| JudgingError(Box::new(error)))?;
        }
        Ok(verdict)
    }
}

impl JudgeArtefact for Judge {
    async fn judge(
        &self,
        _: &str,
        _: Uuid,
        _: &Digest,
        _: OffsetDateTime,
        _: OffsetDateTime,
    ) -> Result<Verdict, JudgingError> {
        self.asked.fetch_add(1, Ordering::Relaxed);
        match &self.judgement {
            Judgement::Gives(verdict) => self.kept(verdict.clone()).await,
            Judgement::TakesLongerThanTheTimeout => {
                tokio::time::sleep(TIMEOUT * 10).await;
                self.kept(Verdict::Compliant { key: key() }).await
            }
            Judgement::CannotReadItsInputs => Err(JudgingError("down".into())),
        }
    }

    async fn is_awaiting_reading(
        &self,
        _: &Verdict,
        _: &str,
        _: Uuid,
        _: &Digest,
    ) -> Result<bool, JudgingError> {
        Ok(self.has_unread)
    }
}

impl ArtefactEvaluation for Judge {
    async fn lacking(&self, _: &Digest) -> Result<Option<UnevaluableReason>, JudgingError> {
        Ok(match &self.judgement {
            Judgement::Gives(Verdict::Unevaluable { reason, .. }) => Some(*reason),
            _ => None,
        })
    }
}

/// An evaluation that makes no progress.
struct NoProgress;

impl EvaluationProgress for NoProgress {
    fn next(&self, _: &Digest) -> impl Future<Output = ()> + Send + 'static {
        std::future::pending()
    }
}

type Gate<K, C> = PullEnforcement<K, C, Arc<Judge>, NoProgress>;

/// The gate, holding no pull until its artefact is evaluated.
fn gate<K, C>(keys: K, cache: C, judge: Arc<Judge>) -> Gate<K, C> {
    let limits = PullLimits {
        judging: TIMEOUT,
        evaluation: Duration::ZERO,
    };
    PullEnforcement::new(keys, cache, judge, NoProgress, limits).waiting_at_most(0)
}

/// When the manifest was pushed, counting how often it was asked.
#[derive(Default)]
struct PushedAt {
    asked: AtomicUsize,
}

impl PulledArtefact for PushedAt {
    async fn pushed_at(&self) -> Option<OffsetDateTime> {
        self.asked.fetch_add(1, Ordering::Relaxed);
        Some(PUSHED_AT)
    }
}

async fn pull(keys: Keys, cache: &Cache) -> PullDecision {
    pull_judged_by(keys, cache, &Judge::unused()).await
}

async fn pull_judged_by(keys: Keys, cache: &Cache, judge: &Arc<Judge>) -> PullDecision {
    gate(keys, cache, Arc::clone(judge))
        .on_pull(REPOSITORY, AUTHORITY, &digest(), &PUSHED_AT)
        .await
}

fn counted(enforcement: &Gate<Keys, &Cache>, name: &str) -> Option<f64> {
    enforcement
        .samples()
        .into_iter()
        .find(|sample| sample.name == name)
        .map(|sample| sample.value)
}

#[tokio::test]
async fn serves_a_pull_whose_cached_verdict_is_compliant() {
    let cache = Cache::holding(Verdict::Compliant { key: key() });
    assert_eq!(pull(Keys::Resolved, &cache).await, PullDecision::Serve);
}

#[tokio::test]
async fn refuses_a_pull_whose_cached_verdict_is_non_compliant_naming_the_rule_and_its_denial() {
    let denial = denial();
    let cache = Cache::holding(Verdict::NonCompliant {
        key: key(),
        denial: Box::new(denial.clone()),
    });
    let PullDecision::Refuse(refusal) = pull(Keys::Resolved, &cache).await else {
        panic!("a non-compliant verdict refuses the pull");
    };
    assert_eq!(
        (
            refusal.kind,
            refusal.rule.as_str(),
            refusal.reference.as_str()
        ),
        (
            RefusalKind::NonCompliant,
            "no-critical",
            denial.reference.as_str()
        )
    );
}

fn cached_refusal() -> Cache {
    Cache::holding(Verdict::NonCompliant {
        key: key(),
        denial: Box::new(denial()),
    })
}

#[tokio::test]
async fn a_cached_refusal_awaiting_what_is_read_is_judged_again_before_it_answers() {
    let cache = cached_refusal();
    let judge = Judge::reading_what_may_meet_its_refusal(Judgement::Gives(Verdict::Compliant {
        key: key(),
    }));
    assert_eq!(
        pull_judged_by(Keys::Resolved, &cache, &judge).await,
        PullDecision::Serve
    );
}

#[tokio::test]
async fn a_cached_refusal_awaiting_what_is_read_is_refused_as_being_evaluated_without_room_to_judge_it()
 {
    let cache = cached_refusal();
    let judge = Judge::reading_what_may_meet_its_refusal(Judgement::Gives(Verdict::Compliant {
        key: key(),
    }));
    let decision = gate(Keys::Resolved, &cache, Arc::clone(&judge))
        .judging_at_most(0)
        .on_pull(REPOSITORY, AUTHORITY, &digest(), &PUSHED_AT)
        .await;
    assert_eq!(
        (decision, judge.asked.load(Ordering::Relaxed)),
        (PullDecision::RefuseUnjudged, 0)
    );
}

#[tokio::test]
async fn a_cached_refusal_awaiting_nothing_is_answered_without_room_to_judge() {
    let cache = cached_refusal();
    let decision = gate(Keys::Resolved, &cache, Judge::unused())
        .judging_at_most(0)
        .on_pull(REPOSITORY, AUTHORITY, &digest(), &PUSHED_AT)
        .await;
    assert!(matches!(decision, PullDecision::Refuse(_)), "{decision:?}");
}

#[tokio::test]
async fn a_cached_refusal_awaiting_what_is_read_answers_when_its_push_time_cannot_be_read() {
    let cache = cached_refusal();
    let judge = Judge::reading_what_may_meet_its_refusal(Judgement::Gives(Verdict::Compliant {
        key: key(),
    }));
    let decision = gate(Keys::Resolved, &cache, judge)
        .on_pull(REPOSITORY, AUTHORITY, &digest(), &Unreadable)
        .await;
    assert!(matches!(decision, PullDecision::Refuse(_)), "{decision:?}");
}

#[tokio::test]
async fn a_refusal_names_who_set_the_rule_and_when() {
    let cache = Cache::holding(Verdict::NonCompliant {
        key: key(),
        denial: Box::new(denial()),
    });
    let PullDecision::Refuse(refusal) = pull(Keys::Resolved, &cache).await else {
        panic!("a non-compliant verdict refuses the pull");
    };
    assert_eq!(
        (refusal.rule_author.as_str(), refusal.rule_modified_at),
        ("alice", datetime!(2026-12-01 09:00 UTC))
    );
}

#[tokio::test]
async fn a_refusal_for_want_of_a_signature_is_of_a_kind_of_its_own() {
    let unsigned = Denial {
        signature: Some(SignatureShortfall::Unsigned),
        ..denial()
    };
    let mut said = Vec::new();
    for denial in [unsigned, denial()] {
        let denial = Box::new(denial);
        let cache = Cache::holding(Verdict::NonCompliant { key: key(), denial });
        let PullDecision::Refuse(refusal) = pull(Keys::Resolved, &cache).await else {
            panic!("a non-compliant verdict refuses the pull");
        };
        said.push(refusal.kind);
    }
    assert_eq!(said, [RefusalKind::Unattested, RefusalKind::NonCompliant]);
}

#[tokio::test]
async fn serves_a_pull_without_a_verdict_once_judged_compliant_there_and_then() {
    let judge = Judge::new(Judgement::Gives(Verdict::Compliant { key: key() }));
    assert_eq!(
        pull_judged_by(Keys::Resolved, &Cache::default(), &judge).await,
        PullDecision::Serve
    );
}

#[tokio::test]
async fn refuses_a_pull_without_a_verdict_once_judged_non_compliant_there_and_then() {
    let judge = Judge::new(Judgement::Gives(Verdict::NonCompliant {
        key: key(),
        denial: Box::new(denial()),
    }));
    let decision = pull_judged_by(Keys::Resolved, &Cache::default(), &judge).await;
    assert!(matches!(decision, PullDecision::Refuse(refusal) if refusal.rule == "no-critical"));
}

#[tokio::test]
async fn refuses_a_pull_as_being_evaluated_when_judging_it_outlasts_the_timeout() {
    let judge = Judge::new(Judgement::TakesLongerThanTheTimeout);
    assert_eq!(
        pull_judged_by(Keys::Resolved, &Cache::default(), &judge).await,
        PullDecision::RefuseUnjudged
    );
}

#[tokio::test]
async fn refuses_a_pull_as_unavailable_when_judging_it_cannot_read_its_inputs() {
    let judge = Judge::new(Judgement::CannotReadItsInputs);
    assert_eq!(
        pull_judged_by(Keys::Resolved, &Cache::default(), &judge).await,
        PullDecision::RefuseUnavailable
    );
}

#[tokio::test]
async fn serves_a_pull_unevaluated_when_the_cached_verdict_finds_its_composition_partial() {
    let cache = Cache::holding(Verdict::Unevaluable {
        key: key(),
        reason: UnevaluableReason::CompositionPartial,
    });
    assert_eq!(
        pull(Keys::Resolved, &cache).await,
        PullDecision::ServeUnevaluated
    );
}

#[tokio::test]
async fn refuses_a_pull_as_unavailable_when_the_verdict_cache_is_unavailable() {
    assert_eq!(
        pull(Keys::Resolved, &Cache::unavailable()).await,
        PullDecision::RefuseUnavailable
    );
}

#[tokio::test]
async fn refuses_a_pull_as_unavailable_when_the_verdict_key_cannot_be_read() {
    assert_eq!(
        pull(Keys::Unavailable, &Cache::default()).await,
        PullDecision::RefuseUnavailable
    );
}

#[tokio::test]
async fn a_pull_with_a_cached_verdict_is_never_judged_again() {
    let judge = Judge::unused();
    let cache = Cache::holding(Verdict::Compliant { key: key() });
    pull_judged_by(Keys::Resolved, &cache, &judge).await;
    assert_eq!(judge.asked.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn every_unevaluated_pull_is_counted() {
    let cache = Cache::holding(Verdict::Unevaluable {
        key: key(),
        reason: UnevaluableReason::CompositionPartial,
    });
    let judge = Judge::unused();
    let enforcement = gate(Keys::Resolved, &cache, Arc::clone(&judge));
    enforcement
        .on_pull(REPOSITORY, AUTHORITY, &digest(), &PUSHED_AT)
        .await;
    enforcement
        .on_pull(REPOSITORY, AUTHORITY, &digest(), &PUSHED_AT)
        .await;
    assert_eq!(
        counted(&enforcement, "vauban_pulls_unevaluated_total"),
        Some(2.0)
    );
}

#[tokio::test]
async fn every_pull_judged_there_and_then_is_counted() {
    let cache = Cache::default();
    let judge = Judge::new(Judgement::Gives(Verdict::Compliant { key: key() }));
    let enforcement = gate(Keys::Resolved, &cache, Arc::clone(&judge));
    enforcement
        .on_pull(REPOSITORY, AUTHORITY, &digest(), &PUSHED_AT)
        .await;
    assert_eq!(
        counted(&enforcement, "vauban_pulls_judged_inline_total"),
        Some(1.0)
    );
}

#[tokio::test]
async fn every_pull_refused_as_being_evaluated_is_counted() {
    let cache = Cache::default();
    let judge = Judge::new(Judgement::TakesLongerThanTheTimeout);
    let enforcement = gate(Keys::Resolved, &cache, Arc::clone(&judge));
    enforcement
        .on_pull(REPOSITORY, AUTHORITY, &digest(), &PUSHED_AT)
        .await;
    assert_eq!(
        counted(&enforcement, "vauban_pulls_refused_unjudged_total"),
        Some(1.0)
    );
}

#[tokio::test]
async fn every_pull_refused_as_unavailable_is_counted() {
    let cache = Cache::unavailable();
    let judge = Judge::unused();
    let enforcement = gate(Keys::Resolved, &cache, Arc::clone(&judge));
    enforcement
        .on_pull(REPOSITORY, AUTHORITY, &digest(), &PUSHED_AT)
        .await;
    assert_eq!(
        counted(&enforcement, "vauban_pulls_refused_unavailable_total"),
        Some(1.0)
    );
}

/// An index, as the registry read it to be.
struct AnIndex;

impl PulledArtefact for AnIndex {
    async fn pushed_at(&self) -> Option<OffsetDateTime> {
        Some(PUSHED_AT)
    }

    async fn is_an_index(&self) -> bool {
        true
    }
}

/// What a pull of an index is answered under a verdict unevaluable for `reason`, and how many pulls
/// are then counted as served without a verdict, in all and by the hour.
async fn index_pulled(reason: UnevaluableReason) -> (PullDecision, Option<f64>, usize) {
    let cache = Cache::holding(Verdict::Unevaluable { key: key(), reason });
    let judge = Judge::unused();
    let enforcement = gate(Keys::Resolved, &cache, Arc::clone(&judge));
    let decision = enforcement
        .on_pull(REPOSITORY, AUTHORITY, &digest(), &AnIndex)
        .await;
    (
        decision,
        counted(&enforcement, "vauban_pulls_unevaluated_total"),
        enforcement.unevaluated_by_hour().held().len(),
    )
}

#[tokio::test]
async fn an_index_which_nothing_composes_is_served_and_not_counted_as_unevaluated() {
    assert_eq!(
        index_pulled(UnevaluableReason::CompositionUnknown).await,
        (PullDecision::Serve, Some(0.0), 0)
    );
}

#[tokio::test]
async fn an_index_policy_s_inputs_could_not_judge_is_counted_as_unevaluated() {
    assert_eq!(
        index_pulled(UnevaluableReason::PolicyInputsUnavailable).await,
        (PullDecision::ServeUnevaluated, Some(1.0), 1)
    );
}

#[tokio::test]
async fn an_index_a_rule_refuses_is_refused() {
    let cache = Cache::holding(Verdict::NonCompliant {
        key: key(),
        denial: Box::new(denial()),
    });
    let judge = Judge::unused();
    let decision = gate(Keys::Resolved, &cache, Arc::clone(&judge))
        .on_pull(REPOSITORY, AUTHORITY, &digest(), &AnIndex)
        .await;
    assert!(matches!(decision, PullDecision::Refuse(_)));
}

#[tokio::test]
async fn every_unevaluated_pull_is_counted_in_the_hour_it_was_served() {
    let cache = Cache::holding(Verdict::Unevaluable {
        key: key(),
        reason: UnevaluableReason::CompositionPartial,
    });
    let judge = Judge::unused();
    let enforcement = gate(Keys::Resolved, &cache, Arc::clone(&judge));
    enforcement
        .on_pull(REPOSITORY, AUTHORITY, &digest(), &PUSHED_AT)
        .await;
    enforcement
        .on_pull(REPOSITORY, AUTHORITY, &digest(), &PUSHED_AT)
        .await;

    let held: u64 = enforcement
        .unevaluated_by_hour()
        .held()
        .iter()
        .map(|(_, pulls)| pulls)
        .sum();
    assert_eq!(held, 2);
}

#[tokio::test]
async fn every_pull_refused_as_unavailable_is_counted_in_the_hour_it_was_refused() {
    let cache = Cache::unavailable();
    let judge = Judge::unused();
    let enforcement = gate(Keys::Resolved, &cache, Arc::clone(&judge));
    enforcement
        .on_pull(REPOSITORY, AUTHORITY, &digest(), &PUSHED_AT)
        .await;
    enforcement
        .on_pull(REPOSITORY, AUTHORITY, &digest(), &PUSHED_AT)
        .await;

    let held = |pulls: &HourlyPulls| pulls.held().iter().map(|(_, pulls)| pulls).sum::<u64>();
    assert_eq!(
        (
            held(enforcement.unavailable().by_hour()),
            held(enforcement.unevaluated_by_hour())
        ),
        (2, 0)
    );
}

#[tokio::test]
async fn a_refusal_names_the_finding_behind_it() {
    let cache = Cache::holding(Verdict::NonCompliant {
        key: key(),
        denial: Box::new(Denial {
            advisory: Some("CVE-2026-1234".to_owned()),
            component: Some("pkg:deb/debian/openssl@3.0.1".to_owned()),
            path: Some("/var/lib/dpkg/status".to_owned()),
            ..denial()
        }),
    });
    let PullDecision::Refuse(refusal) = pull(Keys::Resolved, &cache).await else {
        panic!("a non-compliant verdict refuses the pull");
    };
    assert_eq!(
        (
            refusal.advisory.as_deref(),
            refusal.component.as_deref(),
            refusal.path.as_deref()
        ),
        (
            Some("CVE-2026-1234"),
            Some("pkg:deb/debian/openssl@3.0.1"),
            Some("/var/lib/dpkg/status")
        )
    );
}

#[tokio::test]
async fn a_refusal_for_its_signature_tells_the_client_why_and_what_clears_it() {
    let refused_unsigned = Denial {
        signature: Some(SignatureShortfall::Unsigned),
        ..denial()
    };
    let explanation = refused_unsigned.explanation();
    let cache = Cache::holding(Verdict::NonCompliant {
        key: key(),
        denial: Box::new(refused_unsigned),
    });

    let PullDecision::Refuse(refusal) = pull(Keys::Resolved, &cache).await else {
        panic!("a non-compliant verdict refuses the pull");
    };

    assert_eq!(refusal.explanation.as_deref(), explanation.as_deref());
}

#[tokio::test]
async fn refuses_a_pull_as_being_evaluated_at_once_when_as_many_are_judged_there_and_then_as_it_allows()
 {
    let judge = Judge::new(Judgement::TakesLongerThanTheTimeout);
    let cache = Cache::default();
    let enforcement = gate(Keys::Resolved, &cache, Arc::clone(&judge)).judging_at_most(1);

    let pulled = digest();

    let (_, second) = tokio::join!(
        enforcement.on_pull(REPOSITORY, AUTHORITY, &pulled, &PUSHED_AT),
        enforcement.on_pull(REPOSITORY, AUTHORITY, &pulled, &PUSHED_AT),
    );

    assert_eq!(
        (second, judge.asked.load(Ordering::Relaxed)),
        (PullDecision::RefuseUnjudged, 1)
    );
}

#[tokio::test]
async fn a_pull_retried_after_a_judging_that_outlasted_the_timeout_is_decided_by_what_it_judged() {
    let cache = Arc::new(Cache::default());
    let judge = Judge::keeping_in(&cache, Judgement::TakesLongerThanTheTimeout);
    let enforcement = gate(Keys::Resolved, cache.as_ref(), Arc::clone(&judge));

    let first = enforcement
        .on_pull(REPOSITORY, AUTHORITY, &digest(), &PUSHED_AT)
        .await;
    tokio::time::sleep(TIMEOUT * 20).await;
    let retried = enforcement
        .on_pull(REPOSITORY, AUTHORITY, &digest(), &PUSHED_AT)
        .await;

    assert_eq!(
        (first, retried, judge.asked.load(Ordering::Relaxed)),
        (PullDecision::RefuseUnjudged, PullDecision::Serve, 1)
    );
}

#[tokio::test]
async fn a_judging_that_outlasted_the_timeout_still_counts_among_those_judged_at_once() {
    let judge = Judge::new(Judgement::TakesLongerThanTheTimeout);
    let cache = Cache::default();
    let enforcement = gate(Keys::Resolved, &cache, Arc::clone(&judge)).judging_at_most(1);

    enforcement
        .on_pull(REPOSITORY, AUTHORITY, &digest(), &PUSHED_AT)
        .await;
    let second = enforcement
        .on_pull(REPOSITORY, AUTHORITY, &digest(), &PUSHED_AT)
        .await;

    assert_eq!(
        (second, judge.asked.load(Ordering::Relaxed)),
        (PullDecision::RefuseUnjudged, 1)
    );
}

#[tokio::test]
async fn a_pull_with_a_cached_verdict_never_asks_when_its_manifest_was_pushed() {
    let cache = Cache::holding(Verdict::Compliant { key: key() });
    let pushed = PushedAt::default();
    gate(Keys::Resolved, &cache, Judge::unused())
        .on_pull(REPOSITORY, AUTHORITY, &digest(), &pushed)
        .await;
    assert_eq!(pushed.asked.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn refuses_a_pull_without_a_verdict_as_unavailable_when_its_push_time_cannot_be_read() {
    let judge = Judge::new(Judgement::Gives(Verdict::Compliant { key: key() }));
    let decision = gate(Keys::Resolved, &Cache::default(), judge)
        .on_pull(REPOSITORY, AUTHORITY, &digest(), &Unreadable)
        .await;
    assert_eq!(decision, PullDecision::RefuseUnavailable);
}

/// A push time that cannot be read.
struct Unreadable;

impl PulledArtefact for Unreadable {
    async fn pushed_at(&self) -> Option<OffsetDateTime> {
        None
    }
}

#[tokio::test]
async fn refuses_a_pull_as_being_evaluated_while_its_composition_is_not_recorded() {
    let cache = Cache::holding(Verdict::Unevaluable {
        key: key(),
        reason: UnevaluableReason::CompositionNotRecorded,
    });
    assert_eq!(
        pull(Keys::Resolved, &cache).await,
        PullDecision::RefuseCompositionNotRecorded
    );
}

#[tokio::test]
async fn refuses_a_pull_as_being_evaluated_when_judged_there_and_then_before_its_composition_is_recorded()
 {
    let judge = Judge::new(Judgement::Gives(Verdict::Unevaluable {
        key: key(),
        reason: UnevaluableReason::CompositionNotRecorded,
    }));
    assert_eq!(
        pull_judged_by(Keys::Resolved, &Cache::default(), &judge).await,
        PullDecision::RefuseCompositionNotRecorded
    );
}

#[tokio::test]
async fn refuses_a_pull_as_being_evaluated_while_its_artefact_is_not_matched() {
    let judge = Judge::new(Judgement::Gives(Verdict::Unevaluable {
        key: key(),
        reason: UnevaluableReason::FindingsNotMatched,
    }));
    assert_eq!(
        pull_judged_by(Keys::Resolved, &Cache::default(), &judge).await,
        PullDecision::RefuseUnjudged
    );
}

#[tokio::test]
async fn a_pull_whose_evaluation_was_given_up_on_is_refused_naming_the_step() {
    for (reason, step) in [
        (
            UnevaluableReason::CompositionGivenUp,
            EvaluationStep::Composition,
        ),
        (UnevaluableReason::MatchingGivenUp, EvaluationStep::Matching),
    ] {
        let judge = Judge::new(Judgement::Gives(Verdict::Unevaluable {
            key: key(),
            reason,
        }));
        assert_eq!(
            pull_judged_by(Keys::Resolved, &Cache::default(), &judge).await,
            PullDecision::RefuseGivenUp(step)
        );
    }
}

/// The key before the artefact's composition is recorded, then the key once it is.
#[derive(Default)]
struct ComposedAfterTheFirstPull {
    asked: AtomicUsize,
}

impl VerdictKeys for ComposedAfterTheFirstPull {
    async fn current(
        &self,
        _: &str,
        _: uuid::Uuid,
        _: &Digest,
    ) -> Result<VerdictKey, VerdictKeysError> {
        let composed = self.asked.fetch_add(1, Ordering::Relaxed) > 0;
        Ok(VerdictKey {
            artefact_facts_version: if composed { 2 } else { 1 },
            ..key()
        })
    }
}

/// The key a verdict was kept under, then the key once the policy has changed.
#[derive(Default)]
struct PolicyChangedAfterTheFirstPull {
    asked: AtomicUsize,
}

impl VerdictKeys for PolicyChangedAfterTheFirstPull {
    async fn current(
        &self,
        _: &str,
        _: uuid::Uuid,
        _: &Digest,
    ) -> Result<VerdictKey, VerdictKeysError> {
        let changed = self.asked.fetch_add(1, Ordering::Relaxed) > 0;
        Ok(VerdictKey {
            policy_version: if changed { 2 } else { 1 },
            ..key()
        })
    }
}

#[tokio::test]
async fn a_pull_retried_once_its_composition_is_recorded_is_decided_by_its_verdict() {
    let cache = Cache::holding(Verdict::Unevaluable {
        key: key(),
        reason: UnevaluableReason::CompositionNotRecorded,
    });
    let judge = Judge::new(Judgement::Gives(Verdict::Compliant { key: key() }));
    let enforcement = gate(
        ComposedAfterTheFirstPull::default(),
        &cache,
        Arc::clone(&judge),
    );

    let first = enforcement
        .on_pull(REPOSITORY, AUTHORITY, &digest(), &PUSHED_AT)
        .await;
    let retried = enforcement
        .on_pull(REPOSITORY, AUTHORITY, &digest(), &PUSHED_AT)
        .await;

    assert_eq!(
        (first, retried),
        (
            PullDecision::RefuseCompositionNotRecorded,
            PullDecision::Serve
        )
    );
}

#[tokio::test]
async fn serves_a_pull_unevaluated_when_its_recorded_composition_is_unknown() {
    let cache = Cache::holding(Verdict::Unevaluable {
        key: key(),
        reason: UnevaluableReason::CompositionUnknown,
    });
    assert_eq!(
        pull(Keys::Resolved, &cache).await,
        PullDecision::ServeUnevaluated
    );
}

#[tokio::test]
async fn an_artefact_served_as_unknown_is_refused_once_judged_again_with_no_composition_recorded() {
    let cache = Cache::holding(Verdict::Unevaluable {
        key: key(),
        reason: UnevaluableReason::CompositionUnknown,
    });
    let judge = Judge::new(Judgement::Gives(Verdict::Unevaluable {
        key: key(),
        reason: UnevaluableReason::CompositionNotRecorded,
    }));
    let enforcement = gate(
        PolicyChangedAfterTheFirstPull::default(),
        &cache,
        Arc::clone(&judge),
    );

    let before = enforcement
        .on_pull(REPOSITORY, AUTHORITY, &digest(), &PUSHED_AT)
        .await;
    let after = enforcement
        .on_pull(REPOSITORY, AUTHORITY, &digest(), &PUSHED_AT)
        .await;

    assert_eq!(
        (before, after),
        (
            PullDecision::ServeUnevaluated,
            PullDecision::RefuseCompositionNotRecorded
        )
    );
}

#[tokio::test]
async fn every_pull_refused_until_its_composition_is_recorded_is_counted_as_being_evaluated() {
    let cache = Cache::holding(Verdict::Unevaluable {
        key: key(),
        reason: UnevaluableReason::CompositionNotRecorded,
    });
    let enforcement = gate(Keys::Resolved, &cache, Judge::unused());
    enforcement
        .on_pull(REPOSITORY, AUTHORITY, &digest(), &PUSHED_AT)
        .await;
    assert_eq!(
        counted(&enforcement, "vauban_pulls_refused_unjudged_total"),
        Some(1.0)
    );
}
