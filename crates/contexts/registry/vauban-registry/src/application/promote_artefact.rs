use vauban_identity_contract::{Action, Caller, PrincipalId};
use vauban_policy_contract::{PromotionGate, Refusal};
use vauban_storage::contract::Digest;

use super::port::{
    Access, AuditTrail, Manifests, ManifestsError, PromotedImages, PromotedImagesError,
    Repositories, RepositoriesError, RepositoryAccess,
};
use super::promoted_images::{Decided, decided};
use crate::domain::{
    KeptManifest, ListedManifest, PushedManifest, Repository, RepositoryName, TagName, Unjudgeable,
};

/// An artefact asked to enter `target` from `source`, under `tag`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromotionRequest {
    pub source: RepositoryName,
    pub target: RepositoryName,
    pub digest: Digest,
    pub tag: TagName,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Promotion {
    Promoted,
    /// Refused for the artefact, or for the image its index lists.
    Refused(Refusal, Option<ListedManifest>),
    Unjudgeable(Unjudgeable),
}

#[derive(Debug, thiserror::Error)]
pub enum PromotionError {
    /// No such artefact the caller may promote: an unknown repository or digest, or one the
    /// caller may not read or promote into, answered alike.
    #[error("no artefact the caller may promote is known there")]
    NotFound,
    #[error("`{0}` is a tag of an immutable repository, and points at another manifest")]
    TagImmutable(TagName),
    #[error("the promotion would take its target past its quota")]
    QuotaExceeded,
    #[error("the target is no longer declared and is kept read-only")]
    TargetRetired,
    #[error("whether the caller may promote could not be decided")]
    Undecidable,
    #[error("policy could not be asked")]
    PolicyUnavailable,
    #[error(transparent)]
    Repositories(#[from] RepositoriesError),
    #[error(transparent)]
    Manifests(ManifestsError),
    #[error(transparent)]
    Images(#[from] PromotedImagesError),
}

impl From<ManifestsError> for PromotionError {
    fn from(error: ManifestsError) -> Self {
        match error {
            ManifestsError::TagImmutable(tag) => Self::TagImmutable(tag),
            ManifestsError::QuotaExceeded => Self::QuotaExceeded,
            other => Self::Manifests(other),
        }
    }
}

/// Moves an artefact into another repository when policy, judging it for that repository, lets
/// it; no bytes move, and a refusal is accounted for.
pub struct PromoteArtefact<R, M, I, T, A, G> {
    pub repositories: R,
    pub manifests: M,
    pub images: I,
    pub trail: T,
    pub access: A,
    pub gate: G,
}

impl<R, M, I, T, A, G> PromoteArtefact<R, M, I, T, A, G>
where
    R: Repositories,
    M: Manifests,
    I: PromotedImages,
    T: AuditTrail,
    A: RepositoryAccess,
    G: PromotionGate,
{
    pub async fn promote(
        &self,
        caller: &Caller,
        request: &PromotionRequest,
    ) -> Result<Promotion, PromotionError> {
        let source = self
            .permitted(caller, Action::Read, &request.source)
            .await?;
        let target = self
            .permitted(caller, Action::Promote, &request.target)
            .await?;
        if target.is_retired() {
            return Err(PromotionError::TargetRetired);
        }
        let kept = self
            .manifests
            .kept(source.name(), &request.digest)
            .await?
            .ok_or(PromotionError::NotFound)?;
        let actor = caller.principal();
        let (repository, authority) = (target.name().to_string(), target.authority().as_uuid());
        let decided = decided(
            &self.images,
            source.name(),
            &request.digest,
            |image, pushed_at| {
                let repository = &repository;
                async move {
                    self.gate
                        .on_promotion(repository, authority, &image, pushed_at)
                        .await
                }
            },
        )
        .await?;
        let refused = match decided {
            Decided::Promotable => None,
            Decided::Refused(refusal, listed) => Some(Promotion::Refused(refusal, listed)),
            Decided::Unjudgeable(why) => Some(Promotion::Unjudgeable(why)),
            Decided::Unavailable => return Err(PromotionError::PolicyUnavailable),
        };
        if let Some(refused) = refused {
            self.trail
                .promotion_refused(caller, &target, &request.digest)
                .await;
            return Ok(refused);
        }
        let copies = Copies {
            manifests: &self.manifests,
            source: source.name(),
            target: target.name(),
            actor,
        };
        let mut promoted = Vec::new();
        copies
            .collect(
                &request.digest,
                kept,
                Some(request.tag.clone()),
                &mut promoted,
            )
            .await?;
        self.manifests.promote(&promoted).await?;
        self.trail.promoted(caller, &target, &request.digest).await;
        Ok(Promotion::Promoted)
    }

    async fn permitted(
        &self,
        caller: &Caller,
        action: Action,
        name: &RepositoryName,
    ) -> Result<Repository, PromotionError> {
        let repository = self
            .repositories
            .find(name)
            .await?
            .ok_or(PromotionError::NotFound)?;
        match self.access.decide(caller, action, &repository).await {
            Access::Granted => Ok(repository),
            Access::Refused => Err(PromotionError::NotFound),
            Access::Undecidable => Err(PromotionError::Undecidable),
        }
    }
}

/// What a promotion records in its target: the manifests an index lists before the index.
struct Copies<'a, M> {
    manifests: &'a M,
    source: &'a RepositoryName,
    target: &'a RepositoryName,
    actor: PrincipalId,
}

impl<M: Manifests> Copies<'_, M> {
    async fn collect(
        &self,
        digest: &Digest,
        kept: KeptManifest,
        tag: Option<TagName>,
        into: &mut Vec<PushedManifest>,
    ) -> Result<(), ManifestsError> {
        for reference in &kept.references {
            if let Some(child) = self.manifests.kept(self.source, reference).await? {
                Box::pin(self.collect(reference, child, None, into)).await?;
            }
        }
        into.push(PushedManifest {
            repository: self.target.clone(),
            digest: digest.clone(),
            media_type: kept.media_type,
            tag,
            subject: None,
            references: kept.references,
            lists: kept.lists,
            pushed_by: self.actor,
        });
        Ok(())
    }
}
