//! How a manifest stands as an attachment, from what provenance read it holds: beside its subject
//! only when the repository pulled from holds the image it is about, and waited for only when it
//! is tagged as cosign 2 stores what it attaches.

use time::OffsetDateTime;
use vauban_composition::contract::{ReadModelError as CompositionUnreadable, SuppliedSbomSubjects};
use vauban_policy::application::port::{Attachment, Attachments, HeldAttachments};
use vauban_policy::infrastructure::ReadAttachments;
use vauban_provenance::contract::{AttachedTo, ProvenanceAttachments, ReadModelError};
use vauban_registry::contract::{
    ArtefactHoldings, HeldReferrers, Holding, HoldingsError, ManifestTags, PlacementsError,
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

    async fn attached_among(
        &self,
        manifests: &[Digest],
    ) -> Result<Vec<(Digest, Digest)>, ReadModelError> {
        let AttachedTo::Image(image) = &self.0 else {
            return Ok(Vec::new());
        };
        let read = manifests.iter().filter(|read| **read == manifest());
        Ok(read.map(|read| (read.clone(), image.clone())).collect())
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
                aged_from: OffsetDateTime::UNIX_EPOCH,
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

/// Refers to another manifest: the manifest named `d` alone.
impl HeldReferrers for Tagged {
    async fn are_referrers(&self, held: &[(&str, &Digest)]) -> Result<Vec<bool>, PlacementsError> {
        Ok(held.iter().map(|(_, held)| **held == digest('d')).collect())
    }
}

/// The image the manifest is an SBOM pushed as a referrer of, if it is one.
struct SbomOf(Option<Digest>);

impl SuppliedSbomSubjects for SbomOf {
    async fn subject_of(&self, _: &Digest) -> Result<Option<Digest>, CompositionUnreadable> {
        Ok(self.0.clone())
    }
}

/// The tag cosign 2 stores the signatures of the image under.
fn signature_tag() -> String {
    format!("{}.sig", image().to_string().replace(':', "-"))
}

async fn standing_tagged(provenance: AttachedTo, held_in: &'static str, tag: String) -> Attachment {
    ReadAttachments::new(
        Provenance(provenance),
        HeldIn(held_in),
        Tagged(tag),
        SbomOf(None),
    )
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
        Attachment::BesideItsSubject(image())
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

#[tokio::test]
async fn among_many_only_what_is_held_with_its_image_is_attached() {
    let provenance = Provenance(AttachedTo::Image(image()));
    let attachments = ReadAttachments::new(
        provenance,
        HeldIn(REPOSITORY),
        Tagged(signature_tag()),
        SbomOf(None),
    );
    let (manifest, another) = (manifest(), digest('c'));

    let attached = attachments
        .are_attached(&[
            (REPOSITORY, &manifest),
            (ELSEWHERE, &manifest),
            (REPOSITORY, &another),
        ])
        .await
        .expect("the attachments are readable");

    assert_eq!(attached, [true, false, false]);
}

#[tokio::test]
async fn among_many_a_manifest_that_refers_to_another_and_holds_no_sbom_is_not_attached() {
    let attachments = ReadAttachments::new(
        Provenance(AttachedTo::Nothing),
        HeldIn(REPOSITORY),
        Tagged(signature_tag()),
        SbomOf(None),
    );
    let referrer = digest('d');

    let attached = attachments
        .are_attached(&[(REPOSITORY, &referrer)])
        .await
        .expect("the attachments are readable");

    assert_eq!(attached, [false]);
}

#[tokio::test]
async fn among_many_an_sbom_pushed_as_a_referrer_is_attached_where_its_image_is_held() {
    let attachments = ReadAttachments::new(
        Provenance(AttachedTo::Nothing),
        HeldIn(REPOSITORY),
        Tagged(signature_tag()),
        SbomOf(Some(image())),
    );
    let sbom = digest('d');

    let attached = attachments
        .are_attached(&[(REPOSITORY, &sbom), (ELSEWHERE, &sbom)])
        .await
        .expect("the attachments are readable");

    assert_eq!(attached, [true, false]);
}

#[tokio::test]
async fn an_sbom_pushed_as_a_referrer_of_an_image_held_with_it_is_attached() {
    let attachments = ReadAttachments::new(
        Provenance(AttachedTo::Nothing),
        HeldIn(REPOSITORY),
        Tagged(String::new()),
        SbomOf(Some(image())),
    );

    let standing = attachments
        .standing(REPOSITORY, &digest('d'))
        .await
        .expect("the attachments are readable");

    assert_eq!(standing, Attachment::BesideItsSubject(image()));
}

#[tokio::test]
async fn a_manifest_that_refers_to_nothing_is_no_sbom_beside_any_subject() {
    let attachments = ReadAttachments::new(
        Provenance(AttachedTo::Nothing),
        HeldIn(REPOSITORY),
        Tagged(String::new()),
        SbomOf(Some(image())),
    );

    let standing = attachments
        .standing(REPOSITORY, &manifest())
        .await
        .expect("the attachments are readable");

    assert_eq!(standing, Attachment::NotBesideItsSubject);
}

#[tokio::test]
async fn an_sbom_pushed_as_a_referrer_of_an_image_held_elsewhere_is_not_attached() {
    let attachments = ReadAttachments::new(
        Provenance(AttachedTo::Nothing),
        HeldIn(ELSEWHERE),
        Tagged(String::new()),
        SbomOf(Some(image())),
    );

    let standing = attachments
        .standing(REPOSITORY, &manifest())
        .await
        .expect("the attachments are readable");

    assert_eq!(standing, Attachment::NotBesideItsSubject);
}
