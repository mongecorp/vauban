use time::OffsetDateTime;
use vauban_intel::contract::CurrentAdvisorySet;
use vauban_policy_contract::{Impact, ImpactPreview, PreviewUnavailable};
use vauban_registry::contract::{ArtefactActivity, RepositoryHoldings};

use super::impact_tally::Tally;
use super::port::ForeseeVerdict;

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
        let mut tally = Tally::default();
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
            tally.count(holding, verdict.decision());
        }
        Ok(tally.impact(advisory_set, &self.pulls, now).await)
    }
}

pub(super) fn unavailable(
    error: impl std::error::Error + Send + Sync + 'static,
) -> PreviewUnavailable {
    PreviewUnavailable(Box::new(error))
}
