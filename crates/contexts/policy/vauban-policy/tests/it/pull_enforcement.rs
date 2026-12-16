use std::sync::Mutex;

use time::OffsetDateTime;
use time::macros::datetime;
use vauban_policy::application::PullEnforcement;
use vauban_policy::application::port::{
    VerdictCache, VerdictCacheError, VerdictKeys, VerdictKeysError,
};
use vauban_policy::domain::{Denial, UnevaluableReason, Verdict, VerdictKey};
use vauban_policy_contract::{Enforcement, PullDecision, RefusalKind};
use vauban_storage::contract::Digest;

const REPOSITORY: &str = "team/app";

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
        policy_version: 1,
        advisory_set_version: 1,
        waiver_set_version: 1,
    }
}

/// Resolves every artefact to [`key`], or fails.
enum Keys {
    Resolved,
    Unavailable,
}

impl VerdictKeys for Keys {
    async fn current(&self, _: &str, _: &Digest) -> Result<VerdictKey, VerdictKeysError> {
        match self {
            Keys::Resolved => Ok(key()),
            Keys::Unavailable => Err(VerdictKeysError::Unavailable("down".into())),
        }
    }
}

/// Holds at most one verdict, fails when told to, and remembers whether anything was kept.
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
    async fn find(&self, _: &VerdictKey) -> Result<Option<Verdict>, VerdictCacheError> {
        if self.is_unavailable {
            return Err(VerdictCacheError::Unavailable("down".into()));
        }
        Ok(self.verdict.clone())
    }

    async fn keep(
        &self,
        verdict: &Verdict,
        _: Option<OffsetDateTime>,
    ) -> Result<(), VerdictCacheError> {
        self.kept
            .lock()
            .expect("the cache is not poisoned")
            .push(verdict.clone());
        Ok(())
    }
}

fn denial() -> Denial {
    Denial::mint(
        "no-critical".to_owned(),
        "alice".to_owned(),
        datetime!(2026-12-01 09:00 UTC),
    )
}

async fn pull(keys: Keys, cache: &Cache) -> PullDecision {
    PullEnforcement::new(keys, cache)
        .on_pull(REPOSITORY, &digest())
        .await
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
async fn serves_a_pull_unevaluated_when_no_verdict_is_cached() {
    assert_eq!(
        pull(Keys::Resolved, &Cache::default()).await,
        PullDecision::ServeUnevaluated
    );
}

#[tokio::test]
async fn serves_a_pull_unevaluated_when_the_cached_verdict_is_unevaluable() {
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
async fn serves_a_pull_unevaluated_when_the_verdict_cache_is_unavailable() {
    assert_eq!(
        pull(Keys::Resolved, &Cache::unavailable()).await,
        PullDecision::ServeUnevaluated
    );
}

#[tokio::test]
async fn serves_a_pull_unevaluated_when_the_verdict_key_cannot_be_read() {
    assert_eq!(
        pull(Keys::Unavailable, &Cache::default()).await,
        PullDecision::ServeUnevaluated
    );
}

#[tokio::test]
async fn a_pull_never_computes_a_verdict() {
    let cache = Cache::default();
    pull(Keys::Resolved, &cache).await;
    assert!(
        cache
            .kept
            .lock()
            .expect("the cache is not poisoned")
            .is_empty()
    );
}

#[tokio::test]
async fn every_unevaluated_pull_is_counted() {
    let cache = Cache::default();
    let enforcement = PullEnforcement::new(Keys::Resolved, &cache);
    enforcement.on_pull(REPOSITORY, &digest()).await;
    enforcement.on_pull(REPOSITORY, &digest()).await;
    let counted = enforcement
        .samples()
        .into_iter()
        .find(|sample| sample.name == "vauban_pulls_unevaluated_total")
        .map(|sample| sample.value);
    assert_eq!(counted, Some(2.0));
}

#[tokio::test]
async fn every_unevaluated_pull_is_counted_in_the_hour_it_was_served() {
    let cache = Cache::default();
    let enforcement = PullEnforcement::new(Keys::Resolved, &cache);
    enforcement.on_pull(REPOSITORY, &digest()).await;
    enforcement.on_pull(REPOSITORY, &digest()).await;

    let held: u64 = enforcement
        .unevaluated_by_hour()
        .held()
        .iter()
        .map(|(_, pulls)| pulls)
        .sum();
    assert_eq!(held, 2);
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
