//! How a pulled manifest stands as an attachment, from what provenance read it holds and where
//! the registry holds the image it is about.

use vauban_provenance::contract::{AttachedTo, ProvenanceAttachments};
use vauban_registry::contract::ArtefactHoldings;
use vauban_storage::contract::Digest;

use crate::application::port::{Attachment, Attachments, AttachmentsUnavailable};

pub struct ReadAttachments<P, H> {
    provenance: P,
    holdings: H,
}

impl<P, H> ReadAttachments<P, H> {
    pub fn new(provenance: P, holdings: H) -> Self {
        Self {
            provenance,
            holdings,
        }
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> AttachmentsUnavailable {
    AttachmentsUnavailable(Box::new(error))
}

impl<P: ProvenanceAttachments, H: ArtefactHoldings> Attachments for ReadAttachments<P, H> {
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
            AttachedTo::NotReadYet => Ok(Attachment::NotReadYet),
            AttachedTo::Nothing => Ok(Attachment::NotBesideItsSubject),
        }
    }
}

impl<P, H: ArtefactHoldings> ReadAttachments<P, H> {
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
