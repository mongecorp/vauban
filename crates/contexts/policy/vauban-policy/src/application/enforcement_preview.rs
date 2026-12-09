use std::collections::BTreeMap;

use time::{Duration, OffsetDateTime};
use vauban_intel::contract::CurrentAdvisorySet;
use vauban_policy_contract::{Impact, ImpactPreview, PreviewUnavailable, PullDecision, RuleCount};
use vauban_registry::contract::{ArtefactActivity, Holding, RepositoryHoldings};

use super::port::ForeseeVerdict;
use super::pull_enforcement::pull_decision;

/// How far back a pull counts as recent.
const RECENTLY: Duration = Duration::days(7);

/// What enforcing policy on a declared repository would do to what it holds, judged as a pull
/// would be, keeping no verdict.
pub struct EnforcementPreview<H, P, J, A> {
    pub holdings: H,
    pub pulls: P,
    pub judging: J,
    pub advisory_sets: A,
}

impl<H, P, J, A> ImpactPreview for EnforcementPreview<H, P, J, A>
where
    H: RepositoryHoldings,
    P: ArtefactActivity,
    J: ForeseeVerdict,
    A: CurrentAdvisorySet,
{
    async fn of_enforcing(&self, repository: &str) -> Result<Impact, PreviewUnavailable> {
        let advisory_set = self.advisory_sets.version().await.map_err(unavailable)?;
        let holdings = self
            .holdings
            .held_under(repository)
            .await
            .map_err(unavailable)?;
        let now = OffsetDateTime::now_utc();
        let mut refused = Vec::new();
        let mut by_rule = BTreeMap::<String, u64>::new();
        let mut served_unevaluated = 0;
        for holding in &holdings {
            let verdict = self
                .judging
                .foresee(
                    &holding.repository,
                    holding.authority,
                    &holding.digest,
                    holding.pushed_at,
                    now,
                )
                .await
                .map_err(unavailable)?;
            match pull_decision(Some(verdict.decision())) {
                PullDecision::Refuse(refusal) => {
                    *by_rule.entry(refusal.rule).or_default() += 1;
                    refused.push(holding);
                }
                PullDecision::ServeUnevaluated => served_unevaluated += 1,
                PullDecision::Serve => {}
            }
        }
        let pulled = self.pulled_lately(&refused, now - RECENTLY).await;
        let (mut pulled_recently, mut released, mut neither) = (0, 0, 0);
        for holding in &refused {
            let is_pulled = pulled
                .as_ref()
                .is_some_and(|pulled| pulled.contains(&(&holding.repository, &holding.digest)));
            if is_pulled {
                pulled_recently += 1;
            } else if holding.is_released {
                released += 1;
            } else {
                neither += 1;
            }
        }
        Ok(Impact {
            advisory_set,
            judged: count(holdings.len()),
            refused: count(refused.len()),
            refused_by_rule: by_rule
                .into_iter()
                .map(|(rule, artefacts)| RuleCount { rule, artefacts })
                .collect(),
            served_unevaluated,
            pulled_recently: pulled.map(|_| pulled_recently),
            released,
            neither,
        })
    }
}

impl<H, P, J, A> EnforcementPreview<H, P, J, A>
where
    P: ArtefactActivity,
{
    /// Which of `refused` were pulled from their repository since `since`; none when the pulls
    /// cannot be read.
    async fn pulled_lately<'a>(
        &self,
        refused: &[&'a Holding],
        since: OffsetDateTime,
    ) -> Option<Vec<(&'a String, &'a vauban_storage::contract::Digest)>> {
        let mut by_repository = BTreeMap::<&String, Vec<&Holding>>::new();
        for holding in refused {
            by_repository
                .entry(&holding.repository)
                .or_default()
                .push(holding);
        }
        let mut pulled = Vec::new();
        for (repository, holdings) in by_repository {
            let digests: Vec<_> = holdings
                .iter()
                .map(|holding| holding.digest.clone())
                .collect();
            let found = self
                .pulls
                .pulled_since(repository, &digests, since)
                .await
                .ok()?;
            pulled.extend(
                holdings
                    .into_iter()
                    .filter(|holding| found.contains(&holding.digest))
                    .map(|holding| (&holding.repository, &holding.digest)),
            );
        }
        Some(pulled)
    }
}

fn count(artefacts: usize) -> u64 {
    u64::try_from(artefacts).expect("a count fits in 64 bits")
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> PreviewUnavailable {
    PreviewUnavailable(Box::new(error))
}
