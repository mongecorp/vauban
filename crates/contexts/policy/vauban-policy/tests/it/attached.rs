//! What is attached to an image, as a double.

use vauban_policy::application::port::{
    Attachment, Attachments, AttachmentsUnavailable, HeldAttachments,
};
use vauban_storage::contract::Digest;

/// The one manifest attached to an image wherever it is held, and that image; none for `None`.
#[derive(Clone, Default)]
pub struct Attached(pub Option<(Digest, Digest)>);

impl Attachments for Attached {
    async fn standing(
        &self,
        _: &str,
        manifest: &Digest,
    ) -> Result<Attachment, AttachmentsUnavailable> {
        Ok(match &self.0 {
            Some((attached, image)) if attached == manifest => {
                Attachment::BesideItsSubject(image.clone())
            }
            _ => Attachment::NotBesideItsSubject,
        })
    }
}

impl HeldAttachments for Attached {
    async fn are_attached(
        &self,
        held: &[(&str, &Digest)],
    ) -> Result<Vec<bool>, AttachmentsUnavailable> {
        let attached = self.0.as_ref().map(|(attached, _)| attached);
        Ok(held
            .iter()
            .map(|(_, digest)| Some(*digest) == attached)
            .collect())
    }
}
