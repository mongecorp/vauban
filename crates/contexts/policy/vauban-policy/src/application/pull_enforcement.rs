use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use time::OffsetDateTime;

use vauban_storage::contract::Digest;
use vauban_telemetry::{Kind, Sample};

use super::UnevaluatedPulls;
use super::port::{VerdictCache, VerdictKeys};
use crate::domain::{Decision, Denial, Verdict};
use vauban_policy_contract::{DenialReference, Enforcement, PullDecision, Refusal, RefusalKind};

/// The pull gate: judges by the cached verdict alone, and fails open.
pub struct PullEnforcement<K, C> {
    keys: K,
    cache: C,
    unevaluated: AtomicU64,
    unevaluated_by_hour: Arc<UnevaluatedPulls>,
}

impl<K, C> PullEnforcement<K, C> {
    pub fn new(keys: K, cache: C) -> Self {
        Self {
            keys,
            cache,
            unevaluated: AtomicU64::new(0),
            unevaluated_by_hour: Arc::default(),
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
        vec![Sample {
            name: "vauban_pulls_unevaluated_total",
            help: "Pulls served without a verdict, which bypassed enforcement.",
            kind: Kind::Counter,
            value: self.unevaluated.load(Ordering::Relaxed) as f64,
            labels: Vec::new(),
        }]
    }
}

impl<K: VerdictKeys, C: VerdictCache> PullEnforcement<K, C> {
    async fn cached_verdict(&self, repository: &str, digest: &Digest) -> Option<Verdict> {
        let key = self.keys.current(repository, digest).await.ok()?;
        self.cache.find(&key).await.ok()?
    }
}

impl<K: VerdictKeys, C: VerdictCache> Enforcement for PullEnforcement<K, C> {
    async fn on_pull(&self, repository: &str, digest: &Digest) -> PullDecision {
        let decision = pull_decision(
            self.cached_verdict(repository, digest)
                .await
                .map(Verdict::decision),
        );
        if decision == PullDecision::ServeUnevaluated {
            self.unevaluated.fetch_add(1, Ordering::Relaxed);
            self.unevaluated_by_hour
                .record_at(OffsetDateTime::now_utc());
        }
        decision
    }
}

/// What a pull does with an artefact decided so, or not judged at all: it fails open.
pub(super) fn pull_decision(decision: Option<Decision>) -> PullDecision {
    match decision {
        Some(Decision::Compliant) => PullDecision::Serve,
        Some(Decision::NonCompliant(denial)) => PullDecision::Refuse(refusal(*denial)),
        Some(Decision::Unevaluable(_)) | None => PullDecision::ServeUnevaluated,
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
