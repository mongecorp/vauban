use time::OffsetDateTime;
use vauban_intel::contract::CurrentAdvisorySet;
use vauban_policy_contract::{Impact, PreviewUnavailable};
use vauban_registry::contract::{ArtefactActivity, RepositoryHoldings};

use super::enforcement_preview::unavailable;
use super::impact_tally::{Tally, count};
use super::port::{DecideUnderDraft, Policies, RepositoryNames};
use crate::domain::InvalidPolicy;

/// What a draft policy would do to everything the declared repositories hold, judged as a pull
/// would be, keeping neither the draft nor a verdict.
pub struct DraftPreview<N, H, P, J, A, Q> {
    pub names: N,
    pub holdings: H,
    pub pulls: P,
    pub judging: J,
    pub advisory_sets: A,
    pub policies: Q,
}

/// The impact of a draft, and how many artefacts it refuses from each declared repository it
/// refuses any from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DraftImpact {
    pub impact: Impact,
    pub refused_by_repository: Vec<RepositoryCount>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryCount {
    pub repository: String,
    pub artefacts: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum DraftPreviewError {
    #[error(transparent)]
    Invalid(#[from] InvalidPolicy),
    #[error(transparent)]
    Unavailable(#[from] PreviewUnavailable),
}

impl<N, H, P, J, A, Q> DraftPreview<N, H, P, J, A, Q>
where
    N: RepositoryNames,
    H: RepositoryHoldings,
    P: ArtefactActivity,
    J: DecideUnderDraft,
    A: CurrentAdvisorySet,
    Q: Policies,
{
    /// What `draft`, read over the policy in force as `author` would import it `at`, would refuse.
    pub async fn of(
        &self,
        draft: &str,
        author: &str,
        at: OffsetDateTime,
    ) -> Result<DraftImpact, DraftPreviewError> {
        let (_, in_force) = self.policies.current().await.map_err(unavailable)?;
        let draft = in_force.import(draft, author, at)?;
        let advisory_set = self.advisory_sets.version().await.map_err(unavailable)?;
        let mut held = Vec::new();
        for (_, repository) in self.names.declared().await.map_err(unavailable)? {
            let holdings = self
                .holdings
                .held_under(&repository)
                .await
                .map_err(unavailable)?;
            held.push((repository, holdings));
        }
        let mut tally = Tally::default();
        let mut refused_by_repository = Vec::new();
        for (repository, holdings) in &held {
            let refused_before = tally.refused();
            for holding in holdings {
                let decision = self
                    .judging
                    .decide_under(
                        &draft,
                        &holding.repository,
                        holding.authority,
                        &holding.digest,
                        holding.pushed_at,
                        at,
                    )
                    .await
                    .map_err(unavailable)?;
                tally.count(holding, decision);
            }
            let refused = tally.refused() - refused_before;
            if refused > 0 {
                refused_by_repository.push(RepositoryCount {
                    repository: repository.clone(),
                    artefacts: count(refused),
                });
            }
        }
        Ok(DraftImpact {
            impact: tally.impact(advisory_set, &self.pulls, at).await,
            refused_by_repository,
        })
    }
}
