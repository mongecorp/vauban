use time::OffsetDateTime;
use vauban_intel::contract::CurrentAdvisorySet;
use vauban_policy_contract::{Impact, ImpactPreview, PreviewUnavailable};
use vauban_registry::contract::{ArtefactActivity, Holding, RepositoryHoldings};

use super::impact_tally::Tally;
use super::port::{ForeseeVerdict, HeldAttachments};

/// What enforcing policy on a declared repository would do to what it holds but for what is
/// attached to an image, judged as a pull would be, keeping no verdict.
pub struct EnforcementPreview<H, P, J, A, B> {
    pub holdings: H,
    pub pulls: P,
    pub judging: J,
    pub advisory_sets: A,
    pub attachments: B,
}

impl<H, P, J, A, B> ImpactPreview for EnforcementPreview<H, P, J, A, B>
where
    H: RepositoryHoldings,
    P: ArtefactActivity,
    J: ForeseeVerdict,
    A: CurrentAdvisorySet,
    B: HeldAttachments,
{
    async fn of_enforcing(&self, repository: &str) -> Result<Impact, PreviewUnavailable> {
        let advisory_set = self.advisory_sets.version().await.map_err(unavailable)?;
        let holdings = self
            .holdings
            .held_under(repository)
            .await
            .map_err(unavailable)?;
        let now = OffsetDateTime::now_utc();
        let attached = attached_among(&self.attachments, &holdings).await?;
        let mut tally = Tally::default();
        for (holding, is_attached) in holdings.iter().zip(attached) {
            if is_attached {
                continue;
            }
            let verdict = self
                .judging
                .foresee(
                    &holding.repository,
                    holding.authority,
                    &holding.digest,
                    holding.aged_from,
                    now,
                )
                .await
                .map_err(unavailable)?;
            tally.count(holding, verdict.decision());
        }
        Ok(tally.impact(advisory_set, &self.pulls, now).await)
    }
}

/// Whether each of `holdings` is attached to an image and counted nowhere, in their order.
pub(super) async fn attached_among(
    attachments: &impl HeldAttachments,
    holdings: &[Holding],
) -> Result<Vec<bool>, PreviewUnavailable> {
    let held: Vec<_> = holdings
        .iter()
        .map(|holding| (holding.repository.as_str(), &holding.digest))
        .collect();
    attachments.are_attached(&held).await.map_err(unavailable)
}

pub(super) fn unavailable(
    error: impl std::error::Error + Send + Sync + 'static,
) -> PreviewUnavailable {
    PreviewUnavailable(Box::new(error))
}
