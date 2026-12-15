use vauban_registry::contract::{Holding, HoldingCursor, HoldingsByRepository, RepositoryHoldings};

use super::port::{ExposureError, ExposurePageQueue, RefreshExposure, RefreshExposurePages};
use crate::contract::{ExposureRebuildRequested, RebuiltUpTo, RepositoryExposurePage};

/// How many holdings one page refreshes.
pub const ARTEFACTS_AT_A_TIME: usize = 500;

pub struct ExposurePages<H, R, Q> {
    pub holdings: H,
    pub exposure: R,
    pub queue: Q,
}

impl<H, R, Q> RefreshExposurePages for ExposurePages<H, R, Q>
where
    H: HoldingsByRepository + RepositoryHoldings,
    R: RefreshExposure,
    Q: ExposurePageQueue,
{
    async fn refresh_repository(&self, page: &RepositoryExposurePage) -> Result<(), ExposureError> {
        let held = self
            .holdings
            .held_in(&page.repository, page.after.as_deref(), ARTEFACTS_AT_A_TIME)
            .await?;
        self.refresh(&held).await?;
        if let (ARTEFACTS_AT_A_TIME, Some(last)) = (held.len(), held.last()) {
            let next = RepositoryExposurePage {
                after: Some(last.digest.to_string()),
                ..page.clone()
            };
            self.queue.continue_repository(&next).await?;
        }
        Ok(())
    }

    async fn rebuild(&self, page: &ExposureRebuildRequested) -> Result<(), ExposureError> {
        let after = page.after.as_ref().map(|after| HoldingCursor {
            repository: after.repository.clone(),
            digest: after.digest.clone(),
        });
        let held = self
            .holdings
            .held_after(after.as_ref(), ARTEFACTS_AT_A_TIME)
            .await?;
        self.refresh(&held).await?;
        if let (ARTEFACTS_AT_A_TIME, Some(last)) = (held.len(), held.last()) {
            let next = ExposureRebuildRequested {
                after: Some(RebuiltUpTo {
                    repository: last.repository.clone(),
                    digest: last.digest.to_string(),
                }),
            };
            self.queue.continue_rebuild(&next).await?;
        }
        Ok(())
    }
}

impl<H, R: RefreshExposure, Q> ExposurePages<H, R, Q> {
    async fn refresh(&self, held: &[Holding]) -> Result<(), ExposureError> {
        for holding in held {
            self.exposure
                .refresh_exposure(&holding.digest.to_string())
                .await?;
        }
        Ok(())
    }
}
