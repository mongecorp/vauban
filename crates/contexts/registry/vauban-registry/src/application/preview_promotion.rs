//! Where a caller may promote an artefact it reads, and what policy would decide of that
//! promotion now, recording nothing.

use vauban_identity_contract::Caller;
use vauban_policy_contract::{PromotionDecision, PromotionPreview};
use vauban_storage::contract::Digest;

use super::port::{Promoting, ReadingError, Repositories, RepositoriesError};
use crate::contract::{
    ArtefactPlacements, Placement, PlacementsError, PromotionTargets, PromotionTargetsError,
};
use crate::domain::Repository;

#[derive(Debug, thiserror::Error)]
pub enum PromotionPreviewError {
    #[error(transparent)]
    Placements(#[from] PlacementsError),
    #[error(transparent)]
    Repositories(#[from] RepositoriesError),
    #[error(transparent)]
    Promoting(#[from] ReadingError),
}

/// What previewing a promotion reads: where the caller may read the artefact, the declared
/// repositories, where the caller may promote, and policy's preview.
pub struct PromotionPreviews<L, R, M, G> {
    pub placements: L,
    pub repositories: R,
    pub promoting: M,
    pub preview: G,
}

impl<L, R, M, G> PromotionPreviews<L, R, M, G>
where
    L: ArtefactPlacements,
    R: Repositories,
    M: Promoting,
    G: PromotionPreview,
{
    /// The released repositories the caller may promote `digest` into from `source`; none when
    /// it may not read the artefact there.
    pub async fn targets(
        &self,
        caller: &Caller,
        digest: &Digest,
        source: &str,
    ) -> Result<Option<Vec<Repository>>, PromotionPreviewError> {
        if self.source(caller, digest, source).await?.is_none() {
            return Ok(None);
        }
        Ok(Some(self.released_targets(caller, source).await?))
    }

    /// What policy would decide of promoting `digest` from `source` into `target`, judged as of
    /// when `source` received it; none when the caller may not read it there or promote it there.
    pub async fn preview(
        &self,
        caller: &Caller,
        digest: &Digest,
        source: &str,
        target: &str,
    ) -> Result<Option<PromotionDecision>, PromotionPreviewError> {
        let Some(source) = self.source(caller, digest, source).await? else {
            return Ok(None);
        };
        let Some(target) = self
            .released_targets(caller, &source.repository)
            .await?
            .into_iter()
            .find(|candidate| candidate.name().to_string() == target)
        else {
            return Ok(None);
        };
        let decision = self
            .preview
            .foresee_promotion(
                &target.name().to_string(),
                target.authority().as_uuid(),
                digest,
                source.pushed_at,
            )
            .await;
        Ok(Some(decision))
    }
}

impl<L, R, M, G> PromotionPreviews<L, R, M, G>
where
    L: ArtefactPlacements,
    R: Repositories,
    M: Promoting,
{
    async fn source(
        &self,
        caller: &Caller,
        digest: &Digest,
        source: &str,
    ) -> Result<Option<Placement>, PlacementsError> {
        Ok(self
            .placements
            .readable(caller, digest)
            .await?
            .into_iter()
            .find(|placement| placement.repository == source && placement.is_manifest()))
    }

    async fn released_targets(
        &self,
        caller: &Caller,
        source: &str,
    ) -> Result<Vec<Repository>, PromotionPreviewError> {
        let mut targets = Vec::new();
        for repository in self.repositories.listed().await? {
            let is_candidate =
                repository.rules().is_immutable && repository.name().to_string() != source;
            if is_candidate
                && self
                    .promoting
                    .may_promote(caller, repository.authority())
                    .await?
            {
                targets.push(repository);
            }
        }
        Ok(targets)
    }
}

impl<L, R, M, G> PromotionTargets for PromotionPreviews<L, R, M, G>
where
    L: ArtefactPlacements,
    R: Repositories,
    M: Promoting,
    G: Send + Sync,
{
    async fn has_target(
        &self,
        caller: &Caller,
        digest: &Digest,
        source: &str,
    ) -> Result<bool, PromotionTargetsError> {
        if self
            .source(caller, digest, source)
            .await
            .map_err(|error| PromotionTargetsError(Box::new(error)))?
            .is_none()
        {
            return Ok(false);
        }
        let targets = self
            .released_targets(caller, source)
            .await
            .map_err(|error| PromotionTargetsError(Box::new(error)))?;
        Ok(!targets.is_empty())
    }
}
