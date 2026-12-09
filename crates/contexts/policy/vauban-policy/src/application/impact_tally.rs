use std::collections::BTreeMap;

use time::{Duration, OffsetDateTime};
use vauban_policy_contract::{Impact, PullDecision, RuleCount};
use vauban_registry::contract::{ArtefactActivity, Holding};
use vauban_storage::contract::Digest;

use super::pull_enforcement::pull_decision;
use crate::domain::Decision;

/// How far back a pull counts as recent.
const RECENTLY: Duration = Duration::days(7);

/// What a pull would do with each holding counted so far.
#[derive(Default)]
pub(super) struct Tally<'a> {
    judged: usize,
    refused: Vec<&'a Holding>,
    by_rule: BTreeMap<String, u64>,
    served_unevaluated: u64,
}

impl<'a> Tally<'a> {
    /// Counts `holding` as a pull would treat it under `decision`.
    pub(super) fn count(&mut self, holding: &'a Holding, decision: Decision) {
        self.judged += 1;
        match pull_decision(Some(decision)) {
            PullDecision::Refuse(refusal) => {
                *self.by_rule.entry(refusal.rule).or_default() += 1;
                self.refused.push(holding);
            }
            PullDecision::ServeUnevaluated => self.served_unevaluated += 1,
            PullDecision::Serve => {}
        }
    }

    pub(super) fn refused(&self) -> usize {
        self.refused.len()
    }

    /// The impact counted, its refusals split by whether they were pulled lately or released.
    pub(super) async fn impact(
        self,
        advisory_set: i64,
        pulls: &impl ArtefactActivity,
        now: OffsetDateTime,
    ) -> Impact {
        let pulled = pulled_lately(pulls, &self.refused, now - RECENTLY).await;
        let (mut pulled_recently, mut released, mut neither) = (0, 0, 0);
        for holding in &self.refused {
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
        Impact {
            advisory_set,
            judged: count(self.judged),
            refused: count(self.refused.len()),
            refused_by_rule: self
                .by_rule
                .into_iter()
                .map(|(rule, artefacts)| RuleCount { rule, artefacts })
                .collect(),
            served_unevaluated: self.served_unevaluated,
            pulled_recently: pulled.map(|_| pulled_recently),
            released,
            neither,
        }
    }
}

/// Which of `refused` were pulled from their repository since `since`; none when the pulls cannot
/// be read.
async fn pulled_lately<'a>(
    pulls: &impl ArtefactActivity,
    refused: &[&'a Holding],
    since: OffsetDateTime,
) -> Option<Vec<(&'a String, &'a Digest)>> {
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
        let found = pulls.pulled_since(repository, &digests, since).await.ok()?;
        pulled.extend(
            holdings
                .into_iter()
                .filter(|holding| found.contains(&holding.digest))
                .map(|holding| (&holding.repository, &holding.digest)),
        );
    }
    Some(pulled)
}

pub(super) fn count(artefacts: usize) -> u64 {
    u64::try_from(artefacts).expect("a count fits in 64 bits")
}
