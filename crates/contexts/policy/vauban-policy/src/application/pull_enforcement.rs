use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use time::OffsetDateTime;
use tokio::sync::Semaphore;
use uuid::Uuid;
use vauban_storage::contract::Digest;
use vauban_telemetry::{Kind, Sample};

use super::UnevaluatedPulls;
use super::port::{JudgeArtefact, VerdictCache, VerdictKeys};
use crate::domain::{Decision, Denial, UnevaluableReason, Verdict};
use vauban_policy_contract::{
    DenialReference, Enforcement, EvaluationStep, PullDecision, PushTime, Refusal, RefusalKind,
};

/// How many pulls without a verdict are judged there and then at once, unless told otherwise.
pub const PULLS_JUDGED_AT_ONCE: usize = 8;

/// The pull gate: judges by the cached verdict, judging there and then within `timeout` when
/// there is none, and refuses when policy cannot be asked.
pub struct PullEnforcement<K, C, J> {
    keys: K,
    cache: C,
    judging: J,
    timeout: Duration,
    judging_room: Arc<Semaphore>,
    unevaluated: AtomicU64,
    unevaluated_by_hour: Arc<UnevaluatedPulls>,
    judged_inline: AtomicU64,
    refused_unjudged: AtomicU64,
    refused_unavailable: AtomicU64,
}

/// Why no verdict decided a pull.
enum Undecided {
    Unjudged,
    Unavailable,
}

impl<K, C, J> PullEnforcement<K, C, J> {
    pub fn new(keys: K, cache: C, judging: J, timeout: Duration) -> Self {
        Self {
            keys,
            cache,
            judging,
            timeout,
            judging_room: Arc::new(Semaphore::new(PULLS_JUDGED_AT_ONCE)),
            unevaluated: AtomicU64::new(0),
            unevaluated_by_hour: Arc::default(),
            judged_inline: AtomicU64::new(0),
            refused_unjudged: AtomicU64::new(0),
            refused_unavailable: AtomicU64::new(0),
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

    /// Counts the pulls served without a verdict, by the hour, where `pulls` holds them until
    /// they are written down.
    pub fn counting_hours_in(self, pulls: Arc<UnevaluatedPulls>) -> Self {
        Self {
            unevaluated_by_hour: pulls,
            ..self
        }
    }

    /// The pulls served without a verdict, by the hour, until written down.
    pub fn unevaluated_by_hour(&self) -> &UnevaluatedPulls {
        &self.unevaluated_by_hour
    }

    pub fn samples(&self) -> Vec<Sample> {
        [
            (
                "vauban_pulls_unevaluated_total",
                "Pulls served under a verdict that could not judge the artefact.",
                &self.unevaluated,
            ),
            (
                "vauban_pulls_judged_inline_total",
                "Pulls with no verdict, judged there and then.",
                &self.judged_inline,
            ),
            (
                "vauban_pulls_refused_unjudged_total",
                "Pulls refused because judging them outlasted the pull's timeout.",
                &self.refused_unjudged,
            ),
            (
                "vauban_pulls_refused_unavailable_total",
                "Pulls refused because policy could not be asked.",
                &self.refused_unavailable,
            ),
        ]
        .into_iter()
        .map(|(name, help, counter)| Sample {
            name,
            help,
            kind: Kind::Counter,
            value: counter.load(Ordering::Relaxed) as f64,
            labels: Vec::new(),
        })
        .collect()
    }
}

impl<K: VerdictKeys, C: VerdictCache, J: JudgeArtefact + Clone + 'static> PullEnforcement<K, C, J> {
    async fn verdict(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed: &impl PushTime,
    ) -> Result<Verdict, Undecided> {
        let key = self
            .keys
            .current(repository, digest)
            .await
            .map_err(|_| Undecided::Unavailable)?;
        if let Some(cached) = self
            .cache
            .find(&key)
            .await
            .map_err(|_| Undecided::Unavailable)?
        {
            return Ok(cached);
        }
        let pushed_at = pushed.pushed_at().await.ok_or(Undecided::Unavailable)?;
        let Ok(room) = Arc::clone(&self.judging_room).try_acquire_owned() else {
            return Err(Undecided::Unjudged);
        };
        let (judging, repository, digest) =
            (self.judging.clone(), repository.to_owned(), digest.clone());
        let now = OffsetDateTime::now_utc();
        let judging = tokio::spawn(async move {
            let _room = room;
            judging
                .judge(&repository, authority, &digest, pushed_at, now)
                .await
        });
        let judged = tokio::time::timeout(self.timeout, judging)
            .await
            .map_err(|_| Undecided::Unjudged)?
            .map_err(|_| Undecided::Unavailable)?
            .map_err(|_| Undecided::Unavailable)?;
        self.judged_inline.fetch_add(1, Ordering::Relaxed);
        Ok(judged)
    }
}

impl<K: VerdictKeys, C: VerdictCache, J: JudgeArtefact + Clone + 'static> Enforcement
    for PullEnforcement<K, C, J>
{
    async fn on_pull(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed: &impl PushTime,
    ) -> PullDecision {
        let decision = match self.verdict(repository, authority, digest, pushed).await {
            Ok(verdict) => pull_decision(verdict.decision()),
            Err(Undecided::Unjudged) => PullDecision::RefuseUnjudged,
            Err(Undecided::Unavailable) => PullDecision::RefuseUnavailable,
        };
        let counter = match decision {
            PullDecision::ServeUnevaluated => Some(&self.unevaluated),
            PullDecision::RefuseUnjudged
            | PullDecision::RefuseCompositionNotRecorded
            | PullDecision::RefuseGivenUp(_) => Some(&self.refused_unjudged),
            PullDecision::RefuseUnavailable => Some(&self.refused_unavailable),
            PullDecision::Serve | PullDecision::Refuse(_) => None,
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

/// What a pull does with an artefact decided so.
pub(super) fn pull_decision(decision: Decision) -> PullDecision {
    match decision {
        Decision::Compliant => PullDecision::Serve,
        Decision::NonCompliant(denial) => PullDecision::Refuse(refusal(*denial)),
        Decision::Unevaluable(UnevaluableReason::CompositionNotRecorded) => {
            PullDecision::RefuseCompositionNotRecorded
        }
        Decision::Unevaluable(UnevaluableReason::FindingsNotMatched) => {
            PullDecision::RefuseUnjudged
        }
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
    Refusal {
        kind: RefusalKind::NonCompliant,
        reference: DenialReference::new(denial.reference.as_str().to_owned()),
        rule: denial.rule,
        rule_author: denial.rule_author,
        rule_author_name: None,
        rule_modified_at: denial.rule_modified_at,
        advisory: denial.advisory,
        component: denial.component,
        path: denial.path,
    }
}
