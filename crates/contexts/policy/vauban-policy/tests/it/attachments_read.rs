//! How a manifest stands as an attachment, from what provenance read it holds: beside its subject
//! only when the repository pulled from holds the image it is about.

use time::OffsetDateTime;
use vauban_policy::application::port::{Attachment, Attachments};
use vauban_policy::infrastructure::ReadAttachments;
use vauban_provenance::contract::{AttachedTo, ProvenanceAttachments, ReadModelError};
use vauban_registry::contract::{ArtefactHoldings, Holding, HoldingsError};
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

async fn standing(provenance: AttachedTo, held_in: &'static str) -> Attachment {
    ReadAttachments::new(Provenance(provenance), HeldIn(held_in))
        .standing(REPOSITORY, &manifest())
        .await
        .expect("the attachments are readable")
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
async fn a_manifest_provenance_has_not_read_yet_is_not_read_yet() {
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
