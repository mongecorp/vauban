//! A pull where policy is enforced is held until its artefact is evaluated, told of each step as
//! it is made, and refused as being evaluated once it has waited for as long as it may.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use time::OffsetDateTime;
use time::macros::datetime;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::Instant;
use uuid::Uuid;
use vauban_policy::application::port::{
    ArtefactEvaluation, EvaluationProgress, JudgeArtefact, VerdictCache, VerdictCacheError,
    VerdictKeys, VerdictKeysError,
};
use vauban_policy::application::{JudgingError, PullEnforcement, PullLimits};
use vauban_policy::domain::{UnevaluableReason, Verdict, VerdictKey};
use vauban_policy_contract::{Enforcement, EvaluationStep, PullDecision};
use vauban_storage::contract::Digest;

const PUSHED_AT: OffsetDateTime = datetime!(2026-12-01 08:00 UTC);
const LIMIT: Duration = Duration::from_secs(20);
const JUDGING: Duration = Duration::from_millis(300);

fn digest() -> Digest {
    format!("sha256:{}", "ab".repeat(32))
        .parse()
        .expect("a well-formed digest")
}

fn key() -> VerdictKey {
    VerdictKey {
        repository: "team/app".to_owned(),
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

struct AnyKey;

impl VerdictKeys for AnyKey {
    async fn current(
        &self,
        _: &str,
        _: uuid::Uuid,
        _: &Digest,
    ) -> Result<VerdictKey, VerdictKeysError> {
        Ok(key())
    }
}

/// No verdict is kept here, so every pull asks how far the evaluation is.
struct NothingKept;

impl VerdictCache for NothingKept {
    async fn ever_judged(&self, _: &VerdictKey) -> Result<bool, VerdictCacheError> {
        Ok(false)
    }

    async fn find(&self, _: &VerdictKey) -> Result<Option<Verdict>, VerdictCacheError> {
        Ok(None)
    }

    async fn keep(
        &self,
        kept: &Verdict,
        _: Option<OffsetDateTime>,
    ) -> Result<Verdict, VerdictCacheError> {
        Ok(kept.clone())
    }
}

/// An artefact whose evaluation moves on when a spec says so, compliant once evaluated.
struct Artefact {
    lacking: Mutex<Option<UnevaluableReason>>,
    told: watch::Sender<()>,
    reads: AtomicUsize,
    evaluated_after_reads: usize,
    judged: AtomicUsize,
}

impl Artefact {
    fn lacking(reason: UnevaluableReason) -> Arc<Self> {
        Self::evaluated_after_reads(usize::MAX, reason)
    }

    /// Evaluated just after its evaluation was read for the `reads`th time.
    fn evaluated_after_reads(reads: usize, reason: UnevaluableReason) -> Arc<Self> {
        Arc::new(Self {
            lacking: Mutex::new(Some(reason)),
            told: watch::Sender::new(()),
            reads: AtomicUsize::new(0),
            evaluated_after_reads: reads,
            judged: AtomicUsize::new(0),
        })
    }

    fn moves_on_to(&self, lacking: Option<UnevaluableReason>) {
        self.moves_on_untold_to(lacking);
        self.told.send_replace(());
    }

    fn moves_on_untold_to(&self, lacking: Option<UnevaluableReason>) {
        *self.lacking.lock().expect("not poisoned") = lacking;
    }
}

impl ArtefactEvaluation for Artefact {
    async fn lacking(&self, _: &Digest) -> Result<Option<UnevaluableReason>, JudgingError> {
        let lacking = *self.lacking.lock().expect("not poisoned");
        if self.reads.fetch_add(1, Ordering::Relaxed) + 1 == self.evaluated_after_reads {
            self.moves_on_to(None);
        }
        Ok(lacking)
    }
}

impl JudgeArtefact for Artefact {
    async fn judge(
        &self,
        _: &str,
        _: Uuid,
        _: &Digest,
        _: OffsetDateTime,
        _: OffsetDateTime,
    ) -> Result<Verdict, JudgingError> {
        self.judged.fetch_add(1, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(10)).await;
        Ok(match *self.lacking.lock().expect("not poisoned") {
            Some(reason) => Verdict::Unevaluable { key: key(), reason },
            None => Verdict::Compliant { key: key() },
        })
    }
}

struct Told(Arc<Artefact>);

impl EvaluationProgress for Told {
    fn next(&self, _: &Digest) -> impl Future<Output = ()> + Send + 'static {
        let mut told = self.0.told.subscribe();
        async move {
            told.changed()
                .await
                .expect("the artefact outlives its pulls");
        }
    }
}

type Gate = PullEnforcement<AnyKey, NothingKept, Arc<Artefact>, Told>;

fn gate(artefact: &Arc<Artefact>) -> Gate {
    let limits = PullLimits {
        judging: JUDGING,
        evaluation: LIMIT,
    };
    PullEnforcement::new(
        AnyKey,
        NothingKept,
        Arc::clone(artefact),
        Told(Arc::clone(artefact)),
        limits,
    )
}

/// What the pull is answered, and how long it was held.
async fn pull(gate: &Gate) -> (PullDecision, Duration) {
    let asked = Instant::now();
    let decision = gate
        .on_pull("team/app", Uuid::nil(), &digest(), &PUSHED_AT)
        .await;
    (decision, asked.elapsed())
}

fn sampled(gate: &Gate, name: &str) -> f64 {
    gate.samples()
        .into_iter()
        .find(|sample| sample.name == name)
        .expect("the gate samples it")
        .value
}

/// Completes once as many pulls are held.
async fn held(gate: &Gate, pulls: usize) {
    for _ in 0..1_000 {
        if sampled(gate, "vauban_pulls_waiting") == pulls as f64 {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("never {pulls} pulls held");
}

#[tokio::test(start_paused = true)]
async fn a_pull_is_held_until_its_artefact_is_evaluated_then_served() {
    let artefact = Artefact::lacking(UnevaluableReason::FindingsNotMatched);
    let gate = gate(&artefact);

    let ((decision, _), ()) = tokio::join!(pull(&gate), async {
        held(&gate, 1).await;
        artefact.moves_on_to(None);
    });

    assert_eq!(decision, PullDecision::Serve);
}

#[tokio::test(start_paused = true)]
async fn a_pull_is_held_through_every_step_its_evaluation_still_lacks() {
    let artefact = Artefact::lacking(UnevaluableReason::CompositionNotRecorded);
    let gate = gate(&artefact);

    let ((decision, _), ()) = tokio::join!(pull(&gate), async {
        held(&gate, 1).await;
        artefact.moves_on_to(Some(UnevaluableReason::FindingsNotMatched));
        tokio::time::sleep(LIMIT / 2).await;
        artefact.moves_on_to(None);
    });

    assert_eq!(decision, PullDecision::Serve);
}

#[tokio::test(start_paused = true)]
async fn a_pull_misses_no_step_made_between_reading_the_evaluation_and_being_held() {
    for reads in [1, 2] {
        let artefact =
            Artefact::evaluated_after_reads(reads, UnevaluableReason::FindingsNotMatched);

        let (decision, held_for) = pull(&gate(&artefact)).await;

        assert_eq!(
            decision,
            PullDecision::Serve,
            "evaluated after {reads} reads"
        );
        assert!(held_for < JUDGING, "held for {held_for:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_pull_held_for_an_attachment_is_served_within_a_second_of_its_reading_though_told_nothing()
 {
    let artefact = Artefact::lacking(UnevaluableReason::AttachmentsNotRead);
    let gate = gate(&artefact);

    let ((decision, held_for), ()) = tokio::join!(pull(&gate), async {
        held(&gate, 1).await;
        artefact.moves_on_untold_to(None);
    });

    assert_eq!(decision, PullDecision::Serve);
    assert!(held_for < Duration::from_secs(2), "held for {held_for:?}");
}

#[tokio::test(start_paused = true)]
async fn a_pull_held_for_an_attachment_never_read_is_refused_as_being_evaluated_at_the_limit() {
    let artefact = Artefact::lacking(UnevaluableReason::AttachmentsNotRead);

    let answered = pull(&gate(&artefact)).await;

    assert_eq!(answered, (PullDecision::RefuseUnjudged, LIMIT));
}

#[tokio::test(start_paused = true)]
async fn a_pull_held_as_long_as_it_may_be_is_refused_as_being_evaluated() {
    let artefact = Artefact::lacking(UnevaluableReason::CompositionNotRecorded);
    let gate = gate(&artefact);

    let answered = pull(&gate).await;

    assert_eq!(
        answered,
        (PullDecision::RefuseCompositionNotRecorded, LIMIT)
    );
    assert_eq!(sampled(&gate, "vauban_pulls_refused_unjudged_total"), 1.0);
}

#[tokio::test(start_paused = true)]
async fn a_step_made_while_a_pull_is_held_gives_it_no_more_time() {
    let artefact = Artefact::lacking(UnevaluableReason::CompositionNotRecorded);
    let gate = gate(&artefact);

    let (answered, ()) = tokio::join!(pull(&gate), async {
        tokio::time::sleep(LIMIT / 2).await;
        artefact.moves_on_to(Some(UnevaluableReason::FindingsNotMatched));
    });

    assert_eq!(answered, (PullDecision::RefuseUnjudged, LIMIT));
}

#[tokio::test(start_paused = true)]
async fn a_held_pull_is_refused_at_once_when_its_evaluation_is_given_up_on() {
    let artefact = Artefact::lacking(UnevaluableReason::FindingsNotMatched);
    let gate = gate(&artefact);

    let (answered, ()) = tokio::join!(pull(&gate), async {
        held(&gate, 1).await;
        artefact.moves_on_to(Some(UnevaluableReason::MatchingGivenUp));
    });

    assert_eq!(
        answered,
        (
            PullDecision::RefuseGivenUp(EvaluationStep::Matching),
            Duration::ZERO
        )
    );
}

#[tokio::test(start_paused = true)]
async fn a_pull_is_never_held_for_an_evaluation_given_up_on() {
    let artefact = Artefact::lacking(UnevaluableReason::CompositionGivenUp);

    let answered = pull(&gate(&artefact)).await;

    assert_eq!(
        answered,
        (
            PullDecision::RefuseGivenUp(EvaluationStep::Composition),
            Duration::ZERO
        )
    );
}

#[tokio::test(start_paused = true)]
async fn one_pull_more_than_may_be_held_is_refused_at_once() {
    let artefact = Artefact::lacking(UnevaluableReason::FindingsNotMatched);
    let gate = gate(&artefact).waiting_at_most(1);

    let ((first, _), one_more) = tokio::join!(pull(&gate), async {
        held(&gate, 1).await;
        let one_more = pull(&gate).await;
        artefact.moves_on_to(None);
        one_more
    });

    assert_eq!(
        (first, one_more),
        (
            PullDecision::Serve,
            (PullDecision::RefuseUnjudged, Duration::ZERO)
        )
    );
}

#[tokio::test(start_paused = true)]
async fn every_package_of_a_first_install_is_held_when_a_client_asks_for_them_all_at_once() {
    let artefact = Artefact::lacking(UnevaluableReason::FindingsNotMatched);
    let gate = Arc::new(gate(&artefact));
    let mut pulls = JoinSet::new();
    for _ in 0..700 {
        let gate = Arc::clone(&gate);
        pulls.spawn(async move { pull(&gate).await.0 });
    }
    tokio::time::sleep(LIMIT / 2).await;
    artefact.moves_on_to(None);

    let answered = pulls.join_all().await;

    let refused = answered
        .iter()
        .filter(|decision| **decision != PullDecision::Serve)
        .count();
    assert_eq!(refused, 0);
}

#[tokio::test(start_paused = true)]
async fn a_pull_dropped_while_held_gives_its_place_back() {
    let artefact = Artefact::lacking(UnevaluableReason::FindingsNotMatched);
    let gate = gate(&artefact);

    tokio::select! {
        _ = pull(&gate) => panic!("nothing decides this pull"),
        () = held(&gate, 1) => {}
    }

    assert_eq!(sampled(&gate, "vauban_pulls_waiting"), 0.0);
}

#[tokio::test(start_paused = true)]
async fn pulls_are_held_without_taking_a_place_among_those_judged() {
    let artefact = Artefact::lacking(UnevaluableReason::FindingsNotMatched);
    let gate = gate(&artefact).judging_at_most(0);

    let (_, held_for) = pull(&gate).await;

    assert_eq!(
        (held_for, artefact.judged.load(Ordering::Relaxed)),
        (LIMIT, 0)
    );
}

#[tokio::test(start_paused = true)]
async fn pulls_held_for_one_artefact_take_turns_being_judged_once_it_is_evaluated() {
    let artefact = Artefact::lacking(UnevaluableReason::FindingsNotMatched);
    let gate = gate(&artefact).judging_at_most(1);

    let ((one, _), (two, _), (three, _), ()) =
        tokio::join!(pull(&gate), pull(&gate), pull(&gate), async {
            held(&gate, 3).await;
            artefact.moves_on_to(None);
        });

    assert_eq!([one, two, three], [const { PullDecision::Serve }; 3]);
}
