//! How a manifest stands as an attachment, from what provenance read it holds: beside its subject
//! only when the repository pulled from holds the image it is about, and waited for only when it
//! is tagged as cosign 2 stores what it attaches.

use time::OffsetDateTime;
use vauban_policy::application::port::{Attachment, Attachments};
use vauban_policy::infrastructure::ReadAttachments;
use vauban_provenance::contract::{AttachedTo, ProvenanceAttachments, ReadModelError};
use vauban_registry::contract::{
    ArtefactHoldings, Holding, HoldingsError, ManifestTags, PlacementsError,
};
use vauban_storage::contract::Digest;

const REPOSITORY: &str = "team/app";
const ELSEWHERE: &str = "team/other";

fn digest(fill: char) -> Digest {
    format!("sha256:{}", fill.to_string().repeat(64))
        .parse()
        .expect("a digest")
}

fn manifest() -> Digest {
    digest('a')
}

fn image() -> Digest {
    digest('b')
}

struct Provenance(AttachedTo);

impl ProvenanceAttachments for Provenance {
    async fn attached_to(&self, _: &Digest) -> Result<AttachedTo, ReadModelError> {
        Ok(self.0.clone())
    }
}

/// The image, held in one repository only.
struct HeldIn(&'static str);

impl ArtefactHoldings for HeldIn {
    async fn held(&self, digests: &[Digest]) -> Result<Vec<Holding>, HoldingsError> {
        Ok(digests
            .iter()
            .filter(|held| **held == image())
            .map(|held| Holding {
                digest: held.clone(),
                repository: self.0.to_owned(),
                authority: uuid::Uuid::nil(),
                is_released: false,
                pushed_at: OffsetDateTime::UNIX_EPOCH,
            })
            .collect())
    }
}

/// The one tag the manifest has been pushed under.
struct Tagged(String);

impl ManifestTags for Tagged {
    async fn tags_ever_at(&self, _: &str, _: &Digest) -> Result<Vec<String>, PlacementsError> {
        Ok(vec![self.0.clone()])
    }
}

/// The tag cosign 2 stores the signatures of the image under.
fn signature_tag() -> String {
    format!("{}.sig", image().to_string().replace(':', "-"))
}

async fn standing_tagged(provenance: AttachedTo, held_in: &'static str, tag: String) -> Attachment {
    ReadAttachments::new(Provenance(provenance), HeldIn(held_in), Tagged(tag))
        .standing(REPOSITORY, &manifest())
        .await
        .expect("the attachments are readable")
}

async fn standing(provenance: AttachedTo, held_in: &'static str) -> Attachment {
    standing_tagged(provenance, held_in, signature_tag()).await
}

#[tokio::test]
async fn signatures_about_an_image_the_repository_holds_are_beside_their_subject() {
    assert_eq!(
        standing(AttachedTo::Image(image()), REPOSITORY).await,
        Attachment::BesideItsSubject
    );
}

#[tokio::test]
async fn signatures_about_an_image_only_another_repository_holds_are_not_beside_their_subject() {
    assert_eq!(
        standing(AttachedTo::Image(image()), ELSEWHERE).await,
        Attachment::NotBesideItsSubject
    );
}

#[tokio::test]
async fn an_image_provenance_has_not_read_yet_is_not_beside_any_subject() {
    assert_eq!(
        standing_tagged(AttachedTo::NotReadYet, REPOSITORY, "v1".to_owned()).await,
        Attachment::NotBesideItsSubject
    );
}

#[tokio::test]
async fn a_manifest_under_a_signature_tag_provenance_has_not_read_yet_is_not_read_yet() {
    assert_eq!(
        standing(AttachedTo::NotReadYet, REPOSITORY).await,
        Attachment::NotReadYet
    );
}

#[tokio::test]
async fn a_manifest_attached_to_nothing_is_not_beside_any_subject() {
    assert_eq!(
        standing(AttachedTo::Nothing, REPOSITORY).await,
        Attachment::NotBesideItsSubject
    );
}
