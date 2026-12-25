use vauban_identity_contract::{Action, Caller, PrincipalId};
use vauban_policy_contract::{PromotionGate, Refusal};
use vauban_storage::contract::Digest;

use super::port::{
    Access, AuditTrail, JsonDocuments, Manifests, ManifestsError, PromotedImages,
    PromotedImagesError, Repositories, RepositoriesError, RepositoryAccess,
};
use super::promoted_images::{Decided, decided};
use super::want_attachments::want_attachments;
use crate::domain::{
    Attachment, KeptManifest, LARGEST_MANIFEST, ListedManifest, PushedManifest, Referrer,
    Repository, RepositoryName, TagName, Unjudgeable,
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
pub struct PromoteArtefact<R, M, I, T, A, G, D> {
    pub repositories: R,
    pub manifests: M,
    /// The manifests' documents, read to tell what a tag cosign 2 attached carries.
    pub documents: D,
    pub images: I,
    pub trail: T,
    pub access: A,
    pub gate: G,
}

impl<R, M, I, T, A, G, D> PromoteArtefact<R, M, I, T, A, G, D>
where
    R: Repositories,
    M: Manifests,
    D: JsonDocuments,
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
            |image, pushed_at, arriving_with| {
                let repository = &repository;
                async move {
                    let arriving_with = arriving_with.as_ref();
                    self.gate
                        .on_promotion(repository, authority, &image, pushed_at, arriving_with)
                        .await
                }
            },
        )
        .await?;
        let refused = match decided {
            Decided::Promotable => None,
            Decided::Refused(refusal, listed) => {
                let image = listed
                    .as_ref()
                    .map_or(&request.digest, |listed| &listed.digest);
                want_attachments(&self.manifests, source.name(), image, &refusal).await;
                Some(Promotion::Refused(refusal, listed))
            }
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
            documents: &self.documents,
            source: source.name(),
            target: target.name(),
            is_target_immutable: target.rules().is_immutable,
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

/// How many of what refers to one manifest a promotion takes: an image with thousands of
/// attestations does not make one promotion record them all.
pub const MOST_REFERRERS_PROMOTED: usize = 64;

/// The tags cosign 2 stores what it attaches to a manifest under, after the manifest's digest.
const ATTACHED_UNDER: [&str; 3] = ["sig", "att", "sbom"];

/// What a promotion records in its target: the manifests an index lists before the index, then
/// what is attached to each.
struct Copies<'a, M, D> {
    manifests: &'a M,
    documents: &'a D,
    source: &'a RepositoryName,
    target: &'a RepositoryName,
    is_target_immutable: bool,
    actor: PrincipalId,
}

impl<M: Manifests, D: JsonDocuments> Copies<'_, M, D> {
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
        into.push(self.pushed(digest, kept, tag, None));
        self.referrers(digest, into).await?;
        self.under_its_tags(digest, into).await
    }

    fn pushed(
        &self,
        digest: &Digest,
        kept: KeptManifest,
        tag: Option<TagName>,
        subject: Option<(Digest, Referrer)>,
    ) -> PushedManifest {
        PushedManifest {
            repository: self.target.clone(),
            digest: digest.clone(),
            media_type: kept.media_type,
            tag,
            subject,
            references: kept.references,
            lists: kept.lists,
            has_attachments_to_ask: false,
            is_pulled_through: false,
            pushed_by: self.actor,
        }
    }

    /// What refers to `subject` in the source, as referring to it in the target: the first
    /// [`MOST_REFERRERS_PROMOTED`] by kind, then by digest.
    async fn referrers(
        &self,
        subject: &Digest,
        into: &mut Vec<PushedManifest>,
    ) -> Result<(), ManifestsError> {
        let mut referrers = self.manifests.referrers(self.source, subject, None).await?;
        referrers.sort_by_key(Referrer::kind);
        if let Some(left_behind) = referrers.len().checked_sub(MOST_REFERRERS_PROMOTED)
            && left_behind > 0
        {
            tracing::warn!(
                %subject,
                left_behind,
                "a promotion takes the first {MOST_REFERRERS_PROMOTED} of what refers to a manifest, its signatures first, and leaves the rest behind"
            );
        }
        for referrer in referrers.into_iter().take(MOST_REFERRERS_PROMOTED) {
            if let Some(kept) = self.manifests.kept(self.source, &referrer.digest).await? {
                let digest = referrer.digest.clone();
                into.push(self.pushed(&digest, kept, None, Some((subject.clone(), referrer))));
            }
        }
        Ok(())
    }

    /// What cosign 2 stored under `digest`'s tags in the source, under the same tags in the
    /// target, unless the target holds more there.
    async fn under_its_tags(
        &self,
        digest: &Digest,
        into: &mut Vec<PushedManifest>,
    ) -> Result<(), ManifestsError> {
        for kind in ATTACHED_UNDER {
            let tag: TagName = format!("{}.{kind}", digest.to_string().replace(':', "-"))
                .parse()
                .expect("a digest's tag is a tag");
            let Some(attached) = self.manifests.tagged(self.source, &tag).await? else {
                continue;
            };
            let Some(kept) = self.manifests.kept(self.source, &attached).await? else {
                continue;
            };
            if self.keeps_its_own(&tag, &attached).await? {
                continue;
            }
            into.push(self.pushed(&attached, kept, Some(tag), None));
        }
        Ok(())
    }

    /// Whether the target's `tag` stays where it is rather than move to `attached`: it points
    /// at another manifest, and the target is immutable, that manifest carries something
    /// `attached` does not, or either cannot be read.
    async fn keeps_its_own(
        &self,
        tag: &TagName,
        attached: &Digest,
    ) -> Result<bool, ManifestsError> {
        let Some(held) = self.manifests.tagged(self.target, tag).await? else {
            return Ok(false);
        };
        if held == *attached || self.manifests.kept(self.target, &held).await?.is_none() {
            return Ok(false);
        }
        if self.is_target_immutable {
            return Ok(true);
        }
        let (Some(holding), Some(offered)) = (
            self.attachment(&held).await,
            self.attachment(attached).await,
        ) else {
            return Ok(true);
        };
        if holding.holds_all_of(&offered) {
            return Ok(true);
        }
        if offered.holds_all_of(&holding) {
            return Ok(false);
        }
        tracing::warn!(
            target = %self.target,
            %tag,
            "the target's tag and the source's each carry something the other does not: the target's is kept"
        );
        Ok(true)
    }

    async fn attachment(&self, digest: &Digest) -> Option<Attachment> {
        let document = self.documents.read(digest, LARGEST_MANIFEST).await.ok()??;
        Attachment::of(&document)
    }
}
