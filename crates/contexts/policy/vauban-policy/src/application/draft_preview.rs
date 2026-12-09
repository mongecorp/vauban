use time::OffsetDateTime;
use vauban_identity_contract::{Action, Authorisation, Caller, Outcome, Resource};
use vauban_intel::contract::CurrentAdvisorySet;
use vauban_policy_contract::{Impact, PreviewUnavailable};
use vauban_registry::contract::{ArtefactActivity, RepositoryHoldings};

use super::enforcement_preview::unavailable;
use super::impact_tally::{Tally, count};
use super::port::{DecideUnderDraft, Policies, PreviewDraft, RepositoryNames};
use crate::domain::{AuthoredRule, InvalidPolicy};

/// What a draft policy would do to everything the declared repositories hold, judged as a pull
/// would be, keeping neither the draft nor a verdict.
pub struct DraftPreview<Z, N, H, P, J, A, Q> {
    pub authorisation: Z,
    pub names: N,
    pub holdings: H,
    pub pulls: P,
    pub judging: J,
    pub advisory_sets: A,
    pub policies: Q,
}

/// The impact of a draft, how many artefacts it refuses from each declared repository it
/// refuses any from, and its rules as they would be put in force.
#[derive(Debug, Clone, PartialEq)]
pub struct DraftImpact {
    pub impact: Impact,
    pub refused_by_repository: Vec<RepositoryCount>,
    pub rules: Vec<AuthoredRule>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryCount {
    pub repository: String,
    pub artefacts: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum DraftPreviewError {
    #[error("the caller may not set policy")]
    Refused,
    #[error(transparent)]
    Invalid(#[from] InvalidPolicy),
    #[error(transparent)]
    Unavailable(#[from] PreviewUnavailable),
}

impl<Z, N, H, P, J, A, Q> PreviewDraft for DraftPreview<Z, N, H, P, J, A, Q>
where
    Z: Authorisation,
    N: RepositoryNames,
    H: RepositoryHoldings,
    P: ArtefactActivity,
    J: DecideUnderDraft,
    A: CurrentAdvisorySet,
    Q: Policies,
{
    /// `draft` is read over the policy in force as `caller` would import it `at`.
    async fn of(
        &self,
        caller: &Caller,
        draft: &str,
        at: OffsetDateTime,
    ) -> Result<DraftImpact, DraftPreviewError> {
        if !self.may_set_policy(caller).await? {
            return Err(DraftPreviewError::Refused);
        }
        let (_, in_force) = self.policies.current().await.map_err(unavailable)?;
        let author = caller.principal().as_uuid().to_string();
        let draft = in_force.import(draft, &author, at)?;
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
            rules: draft.rules().to_vec(),
        })
    }
}

impl<Z: Authorisation, N, H, P, J, A, Q> DraftPreview<Z, N, H, P, J, A, Q> {
    async fn may_set_policy(&self, caller: &Caller) -> Result<bool, DraftPreviewError> {
        let (action, resource) = (Action::SetPolicy, Resource::install());
        if !caller.reaches(action, resource) {
            return Ok(false);
        }
        let decision = self
            .authorisation
            .check(caller.principal(), action, resource)
            .await
            .map_err(unavailable)?;
        Ok(decision.outcome() == Outcome::Permitted)
    }
}
