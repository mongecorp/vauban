use std::sync::atomic::{AtomicU64, Ordering};

use vauban_storage::contract::Digest;
use vauban_telemetry::{Kind, Sample};

use super::port::{VerdictCache, VerdictKeys};
use crate::domain::{Denial, Verdict};
use vauban_policy_contract::{DenialReference, Enforcement, PullDecision, Refusal, RefusalKind};

/// The pull gate: judges by the cached verdict alone, and fails open (VFR-18, SAD §4.7).
pub struct PullEnforcement<K, C> {
    keys: K,
    cache: C,
    unevaluated: AtomicU64,
}

impl<K, C> PullEnforcement<K, C> {
    pub fn new(keys: K, cache: C) -> Self {
        Self {
            keys,
            cache,
            unevaluated: AtomicU64::new(0),
        }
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
        match self.cached_verdict(repository, digest).await {
            Some(Verdict::Compliant { .. }) => PullDecision::Serve,
            Some(Verdict::NonCompliant { denial, .. }) => PullDecision::Refuse(refusal(*denial)),
            Some(Verdict::Unevaluable { .. }) | None => {
                self.unevaluated.fetch_add(1, Ordering::Relaxed);
                PullDecision::ServeUnevaluated
            }
        }
    }
}

fn refusal(denial: Denial) -> Refusal {
    Refusal {
        kind: RefusalKind::NonCompliant,
        reference: DenialReference::new(denial.reference.as_str().to_owned()),
        rule: denial.rule,
        rule_author: denial.rule_author,
        rule_modified_at: denial.rule_modified_at,
        advisory: denial.advisory,
        component: denial.component,
        path: denial.path,
    }
}
