//! Where a caller may promote an artefact it reads, and what policy would decide of that
//! promotion now, recording nothing.

use vauban_identity_contract::Caller;
use vauban_policy_contract::{PromotionPreview, Refusal};
use vauban_storage::contract::Digest;

use super::port::{
    PromotedImages, PromotedImagesError, Promoting, ReadingError, Repositories, RepositoriesError,
};
use super::promoted_images::{Decided, decided};
use crate::contract::{
    ArtefactPlacements, Placement, PlacementsError, PromotionTargets, PromotionTargetsError,
};
use crate::domain::{ListedManifest, Repository, RepositoryName, Unjudgeable};

#[derive(Debug, thiserror::Error)]
pub enum PromotionPreviewError {
    #[error(transparent)]
    Placements(#[from] PlacementsError),
    #[error(transparent)]
    Repositories(#[from] RepositoriesError),
    #[error(transparent)]
    Promoting(#[from] ReadingError),
    #[error(transparent)]
    Images(#[from] PromotedImagesError),
    #[error("policy could not be asked")]
    PolicyUnavailable,
}

/// What policy would decide of a promotion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Foreseen {
    Promotable,
    /// Refused for the artefact, or for the image its index lists.
    Refused(Refusal, Option<ListedManifest>),
    Unjudgeable(Unjudgeable),
}

/// Where a caller may promote an artefact.
#[derive(Debug)]
pub struct Reach {
    /// The released repositories, the only ones a promotion may go into.
    pub targets: Vec<Repository>,
    /// Whether the caller may promote into another repository, one that is not released; asked
    /// only when no released repository is a target.
    pub has_unreleased: bool,
}

/// What previewing a promotion reads: where the caller may read the artefact, the declared
/// repositories, where the caller may promote, and policy's preview.
pub struct PromotionPreviews<L, R, M, I, G> {
    pub placements: L,
    pub repositories: R,
    pub promoting: M,
    pub images: I,
    pub preview: G,
}

impl<L, R, M, I, G> PromotionPreviews<L, R, M, I, G>
where
    L: ArtefactPlacements,
    R: Repositories,
    M: Promoting,
    I: PromotedImages,
    G: PromotionPreview,
{
    /// Where the caller may promote `digest` into from `source`; none when it may not read the
    /// artefact there.
    pub async fn targets(
        &self,
        caller: &Caller,
        digest: &Digest,
        source: &str,
    ) -> Result<Option<Reach>, PromotionPreviewError> {
        if self.source(caller, digest, source).await?.is_none() {
            return Ok(None);
        }
        let targets = self.released_targets(caller, source).await?;
        let has_unreleased = targets.is_empty() && self.has_unreleased(caller, source).await?;
        Ok(Some(Reach {
            targets,
            has_unreleased,
        }))
    }

    /// What policy would decide of promoting `digest` from `source` into `target`, judged as of
    /// when `source` received it; none when the caller may not read it there or promote it there.
    pub async fn preview(
        &self,
        caller: &Caller,
        digest: &Digest,
        source: &str,
        target: &str,
    ) -> Result<Option<Foreseen>, PromotionPreviewError> {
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
        let from: RepositoryName = source
            .repository
            .parse()
            .expect("a placement names a repository kept");
        let (repository, authority) = (target.name().to_string(), target.authority().as_uuid());
        let decided = decided(
            &self.images,
            &from,
            digest,
            |image, pushed_at, arriving_with| {
                let repository = &repository;
                async move {
                    let arriving_with = arriving_with.as_ref();
                    self.preview
                        .foresee_promotion(repository, authority, &image, pushed_at, arriving_with)
                        .await
                }
            },
        )
        .await?;
        match decided {
            Decided::Promotable => Ok(Some(Foreseen::Promotable)),
            Decided::Refused(refusal, listed) => Ok(Some(Foreseen::Refused(refusal, listed))),
            Decided::Unjudgeable(why) => Ok(Some(Foreseen::Unjudgeable(why))),
            Decided::Unavailable => Err(PromotionPreviewError::PolicyUnavailable),
        }
    }
}

impl<L, R, M, I, G> PromotionPreviews<L, R, M, I, G>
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

    /// Whether the caller may promote into a repository other than `source` that is not released.
    async fn has_unreleased(
        &self,
        caller: &Caller,
        source: &str,
    ) -> Result<bool, PromotionPreviewError> {
        for repository in self.repositories.listed().await? {
            let is_candidate =
                !repository.rules().is_immutable && repository.name().to_string() != source;
            if is_candidate
                && self
                    .promoting
                    .may_promote(caller, repository.authority())
                    .await?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl<L, R, M, I, G> PromotionTargets for PromotionPreviews<L, R, M, I, G>
where
    L: ArtefactPlacements,
    R: Repositories,
    M: Promoting,
    I: Send + Sync,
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
