//! What is attached to an image in an upstream — signatures, attestations, SBOMs — fetched with it.

use std::time::Duration;

use futures_util::{StreamExt, stream};
use vauban_storage::contract::{BlobStore, Digest};

use super::error::OciError;
use super::remote::{PullThrough, unreachable};
use crate::application::port::{Manifests, ManifestsError, Repositories};
use crate::contract::MOST_ATTACHMENTS;
use crate::domain::{Referrer, ReferrerKind, Repository, RepositoryName, TagName, Upstream};

/// How long an image waits for what is attached to it.
pub(super) const LONGEST_ASKING: Duration = Duration::from_secs(10);

const FETCHED_AT_ONCE: usize = 4;

/// What the tags cosign 2 stores a signature, an attestation and an SBOM under end with.
const COSIGN_KINDS: [&str; 3] = ["sig", "att", "sbom"];

/// Something the upstream has attached to an image.
struct Found {
    digest: Digest,
    /// The tag cosign 2 stored it under, for what does not refer to the image.
    tag: Option<TagName>,
    kind: Attached,
}

/// What an attachment is, as far as fetching what is attached to it goes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Attached {
    Signature,
    Sbom,
    Other,
}

impl Found {
    fn reference(&self) -> String {
        self.tag
            .as_ref()
            .map_or_else(|| self.digest.to_string(), TagName::to_string)
    }
}

impl<R: Repositories, M: Manifests, S: BlobStore + 'static> PullThrough<R, M, S> {
    /// Fetches what the upstream has attached to `subject`; whether all of it is held in time.
    pub(super) async fn keep_attachments(
        &self,
        repository: &Repository,
        upstream: &Upstream,
        subject: &Digest,
    ) -> bool {
        let fetching = self.fetch_attachments(repository, upstream, subject);
        let fetched = tokio::time::timeout(self.downloads.longest_asking, fetching).await;
        let is_answered = fetched.unwrap_or(false);
        if !is_answered {
            tracing::warn!(%subject, "the upstream could not be asked for all that is attached to an image");
        }
        is_answered
    }

    /// Whether the upstream answered for everything attached to `subject`, and for what signs an
    /// SBOM among it; what it gave is held.
    async fn fetch_attachments(
        &self,
        repository: &Repository,
        upstream: &Upstream,
        subject: &Digest,
    ) -> bool {
        let (referrers, stored) = tokio::join!(
            self.referrers(upstream, subject),
            self.stored_by_cosign(upstream, subject),
        );
        let is_answered = referrers.is_ok() && stored.iter().all(Result::is_ok);
        let found = stored.into_iter().flatten().flatten();
        let found: Vec<Found> = found.chain(referrers.into_iter().flatten()).collect();
        let sboms: Vec<Digest> = found
            .iter()
            .filter(|found| found.kind == Attached::Sbom)
            .map(|found| found.digest.clone())
            .collect();
        let room = MOST_ATTACHMENTS.saturating_sub(found.len());
        let is_held = self.are_kept(repository, upstream, found).await;
        let (signing, is_signing_answered) = self.signing(upstream, &sboms, room).await;
        let is_signing_held = self.are_kept(repository, upstream, signing).await;
        is_answered && is_signing_answered && is_held && is_signing_held
    }

    /// Whether nothing is left to ask about any of `found`.
    async fn are_kept(
        &self,
        repository: &Repository,
        upstream: &Upstream,
        found: Vec<Found>,
    ) -> bool {
        let attached: Vec<_> = stream::iter(found)
            .map(|found| self.is_kept(repository, upstream, found))
            .buffer_unordered(FETCHED_AT_ONCE)
            .collect()
            .await;
        attached.into_iter().all(|is_kept| is_kept)
    }

    /// What signs each of `sboms` in the upstream, as referrers or under the tag cosign 2 stores a
    /// signature under, `room` at most in all; whether the upstream answered for each.
    async fn signing(
        &self,
        upstream: &Upstream,
        sboms: &[Digest],
        room: usize,
    ) -> (Vec<Found>, bool) {
        if room == 0 {
            return (Vec::new(), true);
        }
        let asked: Vec<_> = stream::iter(sboms.iter().cloned())
            .map(|sbom| self.signing_of(upstream, sbom))
            .buffer_unordered(FETCHED_AT_ONCE)
            .collect()
            .await;
        let is_answered = asked.iter().all(|(_, is_answered)| *is_answered);
        let mut signing: Vec<_> = asked.into_iter().flat_map(|(found, _)| found).collect();
        signing.truncate(room);
        (signing, is_answered)
    }

    /// What signs `sbom` in the upstream, and whether the upstream answered both questions.
    async fn signing_of(&self, upstream: &Upstream, sbom: Digest) -> (Vec<Found>, bool) {
        let (referrers, stored) = tokio::join!(
            self.referrers(upstream, &sbom),
            self.stored_under(upstream, &sbom, "sig"),
        );
        let is_answered = referrers.is_ok() && stored.is_ok();
        let signatures = referrers.into_iter().flatten();
        let signatures = signatures.filter(|found| found.kind == Attached::Signature);
        (
            stored.into_iter().flatten().chain(signatures).collect(),
            is_answered,
        )
    }

    /// Whether nothing is left to ask about `found`: it is held, already or from now on, or never
    /// will be.
    async fn is_kept(&self, repository: &Repository, upstream: &Upstream, found: Found) -> bool {
        let reference = found.reference();
        let kept = match self.holds(repository.name(), &found).await {
            Ok(true) => Ok(()),
            Ok(false) => self.attach(repository, upstream, &reference).await,
            Err(error) => {
                tracing::error!(%error, "the manifests failed a request");
                Err(OciError::Unavailable)
            }
        };
        is_settled(&reference, &kept)
    }

    async fn holds(&self, name: &RepositoryName, found: &Found) -> Result<bool, ManifestsError> {
        match &found.tag {
            Some(tag) => {
                let held = self.manifests.tagged(name, tag).await?;
                Ok(held.as_ref() == Some(&found.digest))
            }
            None => {
                let held = self.manifests.media_type(name, &found.digest).await?;
                Ok(held.is_some())
            }
        }
    }

    /// The first [`MOST_ATTACHMENTS`] referrers of `subject`, its signatures first.
    async fn referrers(
        &self,
        upstream: &Upstream,
        subject: &Digest,
    ) -> Result<Vec<Found>, OciError> {
        let path = upstream.repository_for("");
        let client = &self.downloads.upstream;
        let listed = client
            .referrers(upstream, &path, subject)
            .await
            .map_err(unreachable)?;
        if let Some(referrers) = listed.as_deref().and_then(referrers_in) {
            return Ok(referrers);
        }
        let fallback = client
            .manifest(upstream, &path, &tag_of(subject))
            .await
            .map_err(unreachable)?;
        Ok(fallback
            .and_then(|index| referrers_in(&index.bytes))
            .unwrap_or_default())
    }

    /// Each tag cosign 2 may have stored something about `subject` under, if it did.
    async fn stored_by_cosign(
        &self,
        upstream: &Upstream,
        subject: &Digest,
    ) -> [Result<Option<Found>, OciError>; 3] {
        let [signature, attestation, sbom] =
            COSIGN_KINDS.map(|kind| self.stored_under(upstream, subject, kind));
        tokio::join!(signature, attestation, sbom).into()
    }

    /// What cosign 2 stored about `subject` under the tag of `kind`, if it did.
    async fn stored_under(
        &self,
        upstream: &Upstream,
        subject: &Digest,
        kind: &str,
    ) -> Result<Option<Found>, OciError> {
        let path = upstream.repository_for("");
        let tag = format!("{}.{kind}", tag_of(subject));
        let held = self.downloads.upstream.tagged(upstream, &path, &tag).await;
        Ok(held.map_err(unreachable)?.map(|digest| Found {
            digest,
            tag: tag.parse().ok(),
            kind: match kind {
                "sig" => Attached::Signature,
                "sbom" => Attached::Sbom,
                _ => Attached::Other,
            },
        }))
    }
}

/// Whether nothing is left to ask about an attachment: it is held, or will never be.
fn is_settled(reference: &str, attached: &Result<(), OciError>) -> bool {
    let Err(error) = attached else {
        return true;
    };
    tracing::warn!(?error, %reference, "an attachment could not be fetched");
    matches!(
        error,
        OciError::ManifestInvalid
            | OciError::ManifestUnknown
            | OciError::ManifestBlobUnknown
            | OciError::TagImmutable
    )
}

/// The first [`MOST_ATTACHMENTS`] an index of referrers lists, by [`Referrer::kind`]; none when
/// `index` is not one.
fn referrers_in(index: &[u8]) -> Option<Vec<Found>> {
    let index: serde_json::Value = serde_json::from_slice(index).ok()?;
    let listed = index["manifests"].as_array()?.iter();
    let mut referrers: Vec<_> = listed.filter_map(referrer_in).collect();
    referrers.sort_by_key(Referrer::kind);
    let first = referrers.into_iter().take(MOST_ATTACHMENTS);
    let found = first.map(|referrer| Found {
        kind: attached_as(&referrer),
        digest: referrer.digest,
        tag: None,
    });
    Some(found.collect())
}

fn attached_as(referrer: &Referrer) -> Attached {
    if referrer.is_sbom() {
        return Attached::Sbom;
    }
    match referrer.kind() {
        ReferrerKind::Signature => Attached::Signature,
        ReferrerKind::AttestationOrSbom | ReferrerKind::Other => Attached::Other,
    }
}

fn referrer_in(descriptor: &serde_json::Value) -> Option<Referrer> {
    let annotations = serde_json::from_value(descriptor["annotations"].clone());
    Some(Referrer {
        digest: descriptor["digest"].as_str()?.parse().ok()?,
        media_type: descriptor["mediaType"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        size: descriptor["size"].as_u64().unwrap_or_default(),
        artifact_type: descriptor["artifactType"].as_str().map(str::to_owned),
        annotations: annotations.unwrap_or_default(),
    })
}

/// The tag a registry without the referrers API lists what is attached to `subject` under.
fn tag_of(subject: &Digest) -> String {
    subject.to_string().replace(':', "-")
}

/// Whether what was fetched as `reference` is itself attached to an image.
pub(super) fn is_attachment(reference: &str, document: &serde_json::Value) -> bool {
    let image = reference.split('.').next().unwrap_or_default();
    let is_tag_of_a_digest = image.replacen('-', ":", 1).parse::<Digest>().is_ok();
    document["subject"].is_object() || (is_tag_of_a_digest && !reference.contains(':'))
}
