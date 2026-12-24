//! How a pulled manifest stands as an attachment, from what provenance read it holds and where
//! the registry holds the image it is about, or, for an SBOM pushed as a referrer, from its manifest.
//! One not read yet is waited for only under the tag cosign 2 stores an image's signatures or
//! attestations under; anything else is judged meanwhile.

use std::collections::{HashMap, HashSet};

use vauban_composition::contract::SuppliedSbomSubjects;
use vauban_provenance::contract::{AttachedTo, ProvenanceAttachments};
use vauban_registry::contract::{ArtefactHoldings, HeldReferrers, ManifestTags};
use vauban_storage::contract::Digest;

use crate::application::port::{Attachment, Attachments, AttachmentsUnavailable, HeldAttachments};

pub struct ReadAttachments<P, H, T, B> {
    provenance: P,
    holdings: H,
    manifests: T,
    sboms: B,
}

impl<P, H, T, B> ReadAttachments<P, H, T, B> {
    pub fn new(provenance: P, holdings: H, manifests: T, sboms: B) -> Self {
        Self {
            provenance,
            holdings,
            manifests,
            sboms,
        }
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> AttachmentsUnavailable {
    AttachmentsUnavailable(Box::new(error))
}

impl<P, H, T, B> Attachments for ReadAttachments<P, H, T, B>
where
    P: ProvenanceAttachments,
    H: ArtefactHoldings,
    T: ManifestTags + HeldReferrers,
    B: SuppliedSbomSubjects,
{
    async fn standing(
        &self,
        repository: &str,
        manifest: &Digest,
    ) -> Result<Attachment, AttachmentsUnavailable> {
        let referrers = self
            .manifests
            .are_referrers(&[(repository, manifest)])
            .await;
        if referrers.map_err(unavailable)?.contains(&true)
            && let Some(subject) = self.sbom_beside_its_subject(repository, manifest).await?
        {
            return Ok(Attachment::BesideItsSubject(subject));
        }
        let attached_to = self
            .provenance
            .attached_to(manifest)
            .await
            .map_err(unavailable)?;
        match attached_to {
            AttachedTo::Image(subject) => self.beside(repository, subject).await,
            AttachedTo::NotReadYet => self.awaited(repository, manifest).await,
            AttachedTo::Nothing => Ok(Attachment::NotBesideItsSubject),
        }
    }
}

impl<P, H: ArtefactHoldings, T: ManifestTags, B> ReadAttachments<P, H, T, B> {
    async fn awaited(
        &self,
        repository: &str,
        manifest: &Digest,
    ) -> Result<Attachment, AttachmentsUnavailable> {
        let tags = self
            .manifests
            .tags_ever_at(repository, manifest)
            .await
            .map_err(unavailable)?;
        Ok(if tags.iter().any(|tag| is_attached_under(tag)) {
            Attachment::NotReadYet
        } else {
            Attachment::NotBesideItsSubject
        })
    }
}

impl<P, H: ArtefactHoldings, T, B> ReadAttachments<P, H, T, B> {
    async fn beside(
        &self,
        repository: &str,
        subject: Digest,
    ) -> Result<Attachment, AttachmentsUnavailable> {
        let holdings = self
            .holdings
            .held(std::slice::from_ref(&subject))
            .await
            .map_err(unavailable)?;
        Ok(
            if holdings
                .iter()
                .any(|holding| holding.repository == repository)
            {
                Attachment::BesideItsSubject(subject)
            } else {
                Attachment::NotBesideItsSubject
            },
        )
    }
}

impl<P, H, T, B> HeldAttachments for ReadAttachments<P, H, T, B>
where
    P: ProvenanceAttachments,
    H: ArtefactHoldings,
    T: HeldReferrers,
    B: SuppliedSbomSubjects,
{
    async fn are_attached(
        &self,
        held: &[(&str, &Digest)],
    ) -> Result<Vec<bool>, AttachmentsUnavailable> {
        let referrers = self
            .manifests
            .are_referrers(held)
            .await
            .map_err(unavailable)?;
        let mut attached = self.are_beside_their_subject(held).await?;
        for (((repository, digest), is_referrer), is_attached) in
            held.iter().zip(referrers).zip(attached.iter_mut())
        {
            if is_referrer && !*is_attached {
                *is_attached = self
                    .sbom_beside_its_subject(repository, digest)
                    .await?
                    .is_some();
            }
        }
        Ok(attached)
    }
}

impl<P, H: ArtefactHoldings, T, B: SuppliedSbomSubjects> ReadAttachments<P, H, T, B> {
    /// The image a referrer is an SBOM of, where `repository` holds it beside it.
    async fn sbom_beside_its_subject(
        &self,
        repository: &str,
        referrer: &Digest,
    ) -> Result<Option<Digest>, AttachmentsUnavailable> {
        let Some(subject) = self.sboms.subject_of(referrer).await.map_err(unavailable)? else {
            return Ok(None);
        };
        Ok(match self.beside(repository, subject).await? {
            Attachment::BesideItsSubject(subject) => Some(subject),
            _ => None,
        })
    }
}

impl<P: ProvenanceAttachments, H: ArtefactHoldings, T, B: Sync> ReadAttachments<P, H, T, B> {
    /// Whether each of `held` holds signatures or attestations of an image held with it.
    async fn are_beside_their_subject(
        &self,
        held: &[(&str, &Digest)],
    ) -> Result<Vec<bool>, AttachmentsUnavailable> {
        let manifests: Vec<Digest> = held.iter().map(|(_, digest)| (*digest).clone()).collect();
        let attached: HashMap<Digest, Digest> = self
            .provenance
            .attached_among(&manifests)
            .await
            .map_err(unavailable)?
            .into_iter()
            .collect();
        if attached.is_empty() {
            return Ok(vec![false; held.len()]);
        }
        let images: Vec<Digest> = attached.values().cloned().collect();
        let holdings = self.holdings.held(&images).await.map_err(unavailable)?;
        let holding: HashSet<(&str, &Digest)> = holdings
            .iter()
            .map(|image| (image.repository.as_str(), &image.digest))
            .collect();
        Ok(held
            .iter()
            .map(|(repository, digest)| {
                attached
                    .get(*digest)
                    .is_some_and(|image| holding.contains(&(*repository, image)))
            })
            .collect())
    }
}

/// Whether `tag` is one cosign 2 stores an image's signatures or attestations under,
/// `sha256-<digest>.sig` or `.att`.
fn is_attached_under(tag: &str) -> bool {
    tag.strip_prefix("sha256-")
        .and_then(|tag| {
            tag.strip_suffix(".sig")
                .or_else(|| tag.strip_suffix(".att"))
        })
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
}
