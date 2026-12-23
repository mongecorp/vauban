//! How a pulled manifest stands as an attachment, from what provenance read it holds and where
//! the registry holds the image it is about. One not read yet is waited for only under the tag
//! cosign 2 stores an image's signatures or attestations under; anything else is judged meanwhile.

use vauban_provenance::contract::{AttachedTo, ProvenanceAttachments};
use vauban_registry::contract::{ArtefactHoldings, ManifestTags};
use vauban_storage::contract::Digest;

use crate::application::port::{Attachment, Attachments, AttachmentsUnavailable};

pub struct ReadAttachments<P, H, T> {
    provenance: P,
    holdings: H,
    tags: T,
}

impl<P, H, T> ReadAttachments<P, H, T> {
    pub fn new(provenance: P, holdings: H, tags: T) -> Self {
        Self {
            provenance,
            holdings,
            tags,
        }
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> AttachmentsUnavailable {
    AttachmentsUnavailable(Box::new(error))
}

impl<P, H, T> Attachments for ReadAttachments<P, H, T>
where
    P: ProvenanceAttachments,
    H: ArtefactHoldings,
    T: ManifestTags,
{
    async fn standing(
        &self,
        repository: &str,
        manifest: &Digest,
    ) -> Result<Attachment, AttachmentsUnavailable> {
        let attached_to = self
            .provenance
            .attached_to(manifest)
            .await
            .map_err(unavailable)?;
        match attached_to {
            AttachedTo::Image(subject) => self.beside(repository, &subject).await,
            AttachedTo::NotReadYet => self.awaited(repository, manifest).await,
            AttachedTo::Nothing => Ok(Attachment::NotBesideItsSubject),
        }
    }
}

impl<P, H: ArtefactHoldings, T: ManifestTags> ReadAttachments<P, H, T> {
    async fn awaited(
        &self,
        repository: &str,
        manifest: &Digest,
    ) -> Result<Attachment, AttachmentsUnavailable> {
        let tags = self
            .tags
            .tags_ever_at(repository, manifest)
            .await
            .map_err(unavailable)?;
        Ok(if tags.iter().any(|tag| is_attached_under(tag)) {
            Attachment::NotReadYet
        } else {
            Attachment::NotBesideItsSubject
        })
    }

    async fn beside(
        &self,
        repository: &str,
        subject: &Digest,
    ) -> Result<Attachment, AttachmentsUnavailable> {
        let holdings = self
            .holdings
            .held(std::slice::from_ref(subject))
            .await
            .map_err(unavailable)?;
        Ok(
            if holdings
                .iter()
                .any(|holding| holding.repository == repository)
            {
                Attachment::BesideItsSubject
            } else {
                Attachment::NotBesideItsSubject
            },
        )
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
