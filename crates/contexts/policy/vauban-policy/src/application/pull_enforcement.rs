use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use time::OffsetDateTime;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, timeout_at};
use uuid::Uuid;
use vauban_storage::contract::Digest;
use vauban_telemetry::{Kind, Sample};

use super::port::{
    ArtefactEvaluation, EvaluationProgress, JudgeArtefact, VerdictCache, VerdictKeys,
};
use super::{HourlyPulls, UnavailablePulls};
use crate::domain::{Decision, Denial, UnevaluableReason, Verdict};
use vauban_policy_contract::{
    DenialReference, Enforcement, EvaluationStep, PullDecision, PulledArtefact, Refusal,
    RefusalKind,
};

/// How many pulls without a verdict are judged there and then at once, unless told otherwise.
pub const PULLS_JUDGED_AT_ONCE: usize = 8;

/// How many pulls wait for their artefact to be evaluated at once, unless told otherwise.
pub const PULLS_WAITING_AT_ONCE: usize = 768;

/// How long a pull held for what is attached to its artefact waits before it asks again: progress on
/// an attachment is told about the attachment, not about the artefact.
const BETWEEN_ASKINGS: Duration = Duration::from_secs(1);

/// How long a pull is held, at most, before it is refused as being evaluated.
#[derive(Debug, Clone, Copy)]
pub struct PullLimits {
    /// For an evaluated artefact to be judged there and then.
    pub judging: Duration,
    /// For an artefact to be evaluated, then judged.
    pub evaluation: Duration,
}

/// The pull gate: judges by the cached verdict, judging there and then when there is none, once
/// the artefact is evaluated, and refuses when policy cannot be asked.
pub struct PullEnforcement<K, C, J, E> {
    keys: K,
    cache: C,
    judging: J,
    progress: E,
    limits: PullLimits,
    judging_room: Arc<Semaphore>,
    waiting_room: Semaphore,
    waiting_places: usize,
    unevaluated: AtomicU64,
    unevaluated_by_hour: Arc<HourlyPulls>,
    judged_inline: AtomicU64,
    refused_unjudged: AtomicU64,
    unavailable: Arc<UnavailablePulls>,
}

/// Why no verdict decided a pull.
enum Undecided {
    Unjudged,
    Unavailable(Cause),
}

type Cause = Box<dyn std::error::Error + Send + Sync>;

fn unavailable(cause: impl Into<Cause>) -> Undecided {
    Undecided::Unavailable(cause.into())
}

/// One pull, as the gate is asked about it.
struct Pull<'a, P> {
    repository: &'a str,
    authority: Uuid,
    digest: &'a Digest,
    pulled: &'a P,
}

impl<K, C, J, E> PullEnforcement<K, C, J, E> {
    pub fn new(keys: K, cache: C, judging: J, progress: E, limits: PullLimits) -> Self {
        Self {
            keys,
            cache,
            judging,
            progress,
            limits,
            judging_room: Arc::new(Semaphore::new(PULLS_JUDGED_AT_ONCE)),
            waiting_room: Semaphore::new(PULLS_WAITING_AT_ONCE),
            waiting_places: PULLS_WAITING_AT_ONCE,
            unevaluated: AtomicU64::new(0),
            unevaluated_by_hour: Arc::default(),
            judged_inline: AtomicU64::new(0),
            refused_unjudged: AtomicU64::new(0),
            unavailable: Arc::default(),
        }
    }

    /// Judges at most `pulls` without a verdict there and then at once; one more is refused as being
    /// evaluated.
    pub fn judging_at_most(self, pulls: usize) -> Self {
        Self {
            judging_room: Arc::new(Semaphore::new(pulls)),
            ..self
        }
    }

    /// Holds at most `pulls` at once until their artefact is evaluated; one more is refused as being
    /// evaluated.
    pub fn waiting_at_most(self, pulls: usize) -> Self {
        Self {
            waiting_room: Semaphore::new(pulls),
            waiting_places: pulls,
            ..self
        }
    }

    /// Counts by the hour the pulls served without a verdict, and those refused because policy could
    /// not be asked, where each is held until written down.
    pub fn counting_hours_in(
        self,
        unevaluated: Arc<HourlyPulls>,
        unavailable: Arc<HourlyPulls>,
    ) -> Self {
        Self {
            unevaluated_by_hour: unevaluated,
            unavailable: Arc::new(UnavailablePulls::counting_hours_in(unavailable)),
            ..self
        }
    }

    /// The pulls served without a verdict, by the hour, until written down.
    pub fn unevaluated_by_hour(&self) -> &HourlyPulls {
        &self.unevaluated_by_hour
    }

    /// The pulls refused because policy could not be asked, by the hour, until written down.
    pub fn unavailable(&self) -> Arc<UnavailablePulls> {
        Arc::clone(&self.unavailable)
    }

    pub fn samples(&self) -> Vec<Sample> {
        [
            (
                "vauban_pulls_unevaluated_total",
                "Pulls served under a verdict that could not judge the artefact.",
                self.unevaluated.load(Ordering::Relaxed),
            ),
            (
                "vauban_pulls_judged_inline_total",
                "Pulls with no verdict, judged there and then.",
                self.judged_inline.load(Ordering::Relaxed),
            ),
            (
                "vauban_pulls_refused_unjudged_total",
                "Pulls refused because judging them outlasted the pull's timeout.",
                self.refused_unjudged.load(Ordering::Relaxed),
            ),
            (
                "vauban_pulls_refused_unavailable_total",
                "Pulls refused because policy could not be asked.",
                self.unavailable.refused(),
            ),
        ]
        .into_iter()
        .map(|(name, help, pulls)| Sample {
            name,
            help,
            kind: Kind::Counter,
            value: pulls as f64,
            labels: Vec::new(),
        })
        .chain([self.waiting()])
        .collect()
    }

    fn waiting(&self) -> Sample {
        Sample {
            name: "vauban_pulls_waiting",
            help: "Pulls held until their artefact is evaluated.",
            kind: Kind::Gauge,
            value: (self.waiting_places - self.waiting_room.available_permits()) as f64,
            labels: Vec::new(),
        }
    }
}

impl<K, C, J, E> PullEnforcement<K, C, J, E>
where
    K: VerdictKeys,
    C: VerdictCache,
    J: JudgeArtefact + ArtefactEvaluation + Clone + 'static,
    E: EvaluationProgress,
{
    /// The verdict on an artefact, held for while the artefact is still being evaluated.
    async fn verdict(&self, pull: &Pull<'_, impl PulledArtefact>) -> Result<Verdict, Undecided> {
        let verdict = self.verdict_now(pull, None).await?;
        if !verdict.is_awaiting_evaluation() {
            return Ok(verdict);
        }
        let Ok(_place) = self.waiting_room.try_acquire() else {
            return Ok(verdict);
        };
        let deadline = Instant::now() + self.limits.evaluation;
        loop {
            let progress = self.progress.next(pull.digest);
            let verdict = self.verdict_now(pull, Some(deadline)).await?;
            if !verdict.is_awaiting_evaluation() {
                return Ok(verdict);
            }
            let asked_again = if verdict.is_awaiting_attachments() {
                deadline.min(Instant::now() + BETWEEN_ASKINGS)
            } else {
                deadline
            };
            let is_told = timeout_at(asked_again, progress).await.is_ok();
            if !is_told && asked_again == deadline {
                return Ok(verdict);
            }
        }
    }

    /// The verdict as the evaluation stands. A pull `held_until` some time takes its turn to be
    /// judged until then; any other is judged at once or not at all.
    async fn verdict_now(
        &self,
        pull: &Pull<'_, impl PulledArtefact>,
        held_until: Option<Instant>,
    ) -> Result<Verdict, Undecided> {
        let key = self
            .keys
            .current(pull.repository, pull.authority, pull.digest)
            .await
            .map_err(unavailable)?;
        if let Some(cached) = self.cache.find(&key).await.map_err(unavailable)? {
            return self.standing(pull, cached, held_until).await;
        }
        let lacking = self
            .judging
            .lacking(pull.digest)
            .await
            .map_err(unavailable)?;
        if let Some(reason) = lacking.filter(UnevaluableReason::is_provisional) {
            return Ok(Verdict::Unevaluable { key, reason });
        }
        let pushed_at = pull
            .pulled
            .pushed_at()
            .await
            .ok_or_else(|| unavailable("when it was pushed cannot be read"))?;
        self.judged_in_turn(pull, pushed_at, held_until).await
    }

    /// The verdict judged in its turn: at once or not at all, or until `held_until`.
    async fn judged_in_turn(
        &self,
        pull: &Pull<'_, impl PulledArtefact>,
        pushed_at: OffsetDateTime,
        held_until: Option<Instant>,
    ) -> Result<Verdict, Undecided> {
        let judging_room = Arc::clone(&self.judging_room);
        let (room, deadline) = match held_until {
            None => (
                judging_room.try_acquire_owned().ok(),
                Instant::now() + self.limits.judging,
            ),
            Some(deadline) => (
                timeout_at(deadline, judging_room.acquire_owned())
                    .await
                    .ok()
                    .and_then(Result::ok),
                deadline,
            ),
        };
        let room = room.ok_or(Undecided::Unjudged)?;
        self.judged(pull, pushed_at, room, deadline).await
    }

    /// `cached`, unless it is a refusal still awaiting what is read: then judged again in its turn.
    async fn standing(
        &self,
        pull: &Pull<'_, impl PulledArtefact>,
        cached: Verdict,
        held_until: Option<Instant>,
    ) -> Result<Verdict, Undecided> {
        let awaiting = self
            .judging
            .is_awaiting_reading(&cached, pull.repository, pull.authority, pull.digest)
            .await;
        if !awaiting.is_ok_and(|is_awaiting| is_awaiting) {
            return Ok(cached);
        }
        let Some(pushed_at) = pull.pulled.pushed_at().await else {
            return Ok(cached);
        };
        self.judged_in_turn(pull, pushed_at, held_until).await
    }

    /// The verdict judged there and then in `room`, which is kept until judging ends even when that
    /// outlasts `deadline`.
    async fn judged(
        &self,
        pull: &Pull<'_, impl PulledArtefact>,
        pushed_at: OffsetDateTime,
        room: OwnedSemaphorePermit,
        deadline: Instant,
    ) -> Result<Verdict, Undecided> {
        let (judging, repository, digest) = (
            self.judging.clone(),
            pull.repository.to_owned(),
            pull.digest.clone(),
        );
        let authority = pull.authority;
        let now = OffsetDateTime::now_utc();
        let judging = tokio::spawn(async move {
            let _room = room;
            judging
                .judge(&repository, authority, &digest, pushed_at, now)
                .await
        });
        let judged = timeout_at(deadline, judging)
            .await
            .map_err(|_| Undecided::Unjudged)?
            .map_err(unavailable)?
            .map_err(unavailable)?;
        if !judged.is_provisional() {
            self.judged_inline.fetch_add(1, Ordering::Relaxed);
        }
        Ok(judged)
    }
}

impl<K, C, J, E> Enforcement for PullEnforcement<K, C, J, E>
where
    K: VerdictKeys,
    C: VerdictCache,
    J: JudgeArtefact + ArtefactEvaluation + Clone + 'static,
    E: EvaluationProgress,
{
    async fn on_pull(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pulled: &impl PulledArtefact,
    ) -> PullDecision {
        let pull = Pull {
            repository,
            authority,
            digest,
            pulled,
        };
        let decision = match self.verdict(&pull).await {
            Ok(verdict) if is_uncomposed(&verdict) && pulled.is_an_index().await => {
                PullDecision::Serve
            }
            Ok(verdict) => pull_decision(verdict.decision()),
            Err(Undecided::Unjudged) => PullDecision::RefuseUnjudged,
            Err(Undecided::Unavailable(cause)) => {
                self.unavailable.record(repository, digest, cause.as_ref());
                PullDecision::RefuseUnavailable
            }
        };
        let counter = match decision {
            PullDecision::ServeUnevaluated => Some(&self.unevaluated),
            PullDecision::RefuseUnjudged
            | PullDecision::RefuseCompositionNotRecorded
            | PullDecision::RefuseGivenUp(_) => Some(&self.refused_unjudged),
            PullDecision::Serve | PullDecision::Refuse(_) | PullDecision::RefuseUnavailable => None,
        };
        if let Some(counter) = counter {
            counter.fetch_add(1, Ordering::Relaxed);
        }
        if decision == PullDecision::ServeUnevaluated {
            self.unevaluated_by_hour
                .record_at(OffsetDateTime::now_utc());
        }
        decision
    }
}

/// Whether nothing composes the artefact, which is how an index stands: each image it lists is
/// composed and judged on its own.
fn is_uncomposed(verdict: &Verdict) -> bool {
    matches!(
        verdict,
        Verdict::Unevaluable {
            reason: UnevaluableReason::CompositionUnknown,
            ..
        }
    )
}

/// What a pull does with an artefact decided so.
pub(super) fn pull_decision(decision: Decision) -> PullDecision {
    match decision {
        Decision::Compliant => PullDecision::Serve,
        Decision::NonCompliant(denial) => PullDecision::Refuse(refusal(*denial)),
        Decision::Unevaluable(UnevaluableReason::CompositionNotRecorded) => {
            PullDecision::RefuseCompositionNotRecorded
        }
        Decision::Unevaluable(
            UnevaluableReason::FindingsNotMatched | UnevaluableReason::AttachmentsNotRead,
        ) => PullDecision::RefuseUnjudged,
        Decision::Unevaluable(UnevaluableReason::CompositionGivenUp) => {
            PullDecision::RefuseGivenUp(EvaluationStep::Composition)
        }
        Decision::Unevaluable(UnevaluableReason::MatchingGivenUp) => {
            PullDecision::RefuseGivenUp(EvaluationStep::Matching)
        }
        Decision::Unevaluable(_) => PullDecision::ServeUnevaluated,
    }
}

pub(super) fn refusal(denial: Denial) -> Refusal {
    let explanation = denial.explanation().map(String::into_boxed_str);
    let kind = if denial.is_cleared_by_an_attachment() {
        RefusalKind::Unattested
    } else {
        RefusalKind::NonCompliant
    };
    Refusal {
        kind,
        reference: DenialReference::new(denial.reference.as_str().to_owned()),
        rule: denial.rule,
        rule_author: denial.rule_author,
        rule_author_name: None,
        rule_modified_at: denial.rule_modified_at,
        advisory: denial.advisory,
        component: denial.component,
        path: denial.path,
        explanation,
    }
}
