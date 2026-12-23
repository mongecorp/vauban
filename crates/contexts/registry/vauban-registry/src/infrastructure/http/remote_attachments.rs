//! What is attached to an image in an upstream — signatures, attestations, SBOMs — fetched with it.

use std::time::Duration;

use futures_util::{StreamExt, stream};
use vauban_storage::contract::{BlobStore, Digest};

use super::error::OciError;
use super::remote::{PullThrough, unreachable};
use crate::application::port::{Manifests, Repositories};
use crate::contract::MOST_ATTACHMENTS;
use crate::domain::{Referrer, Repository, Upstream};

/// How long an image waits for what is attached to it.
pub(super) const LONGEST_ASKING: Duration = Duration::from_secs(10);

const FETCHED_AT_ONCE: usize = 4;

/// What the tags cosign 2 stores a signature, an attestation and an SBOM under end with.
const COSIGN_KINDS: [&str; 3] = ["sig", "att", "sbom"];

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

    /// Whether the upstream answered for everything attached to `subject`; what it gave is held.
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
        let references = stored.into_iter().flatten().flatten();
        let references = references.chain(referrers.into_iter().flatten());
        let attached: Vec<_> = stream::iter(references)
            .map(|reference| async move {
                let attached = self.attach(repository, upstream, &reference).await;
                is_settled(&reference, &attached)
            })
            .buffer_unordered(FETCHED_AT_ONCE)
            .collect()
            .await;
        is_answered && attached.into_iter().all(|is_settled| is_settled)
    }

    /// The first [`MOST_ATTACHMENTS`] referrers of `subject`, its signatures first.
    async fn referrers(
        &self,
        upstream: &Upstream,
        subject: &Digest,
    ) -> Result<Vec<String>, OciError> {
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
    ) -> [Result<Option<String>, OciError>; 3] {
        let path = &upstream.repository_for("");
        let [signature, attestation, sbom] = COSIGN_KINDS.map(|kind| async move {
            let tag = format!("{}.{kind}", tag_of(subject));
            let held = self.downloads.upstream.tagged(upstream, path, &tag).await;
            Ok(held.map_err(unreachable)?.map(|_| tag))
        });
        tokio::join!(signature, attestation, sbom).into()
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
fn referrers_in(index: &[u8]) -> Option<Vec<String>> {
    let index: serde_json::Value = serde_json::from_slice(index).ok()?;
    let listed = index["manifests"].as_array()?.iter();
    let mut referrers: Vec<_> = listed.filter_map(referrer_in).collect();
    referrers.sort_by_key(Referrer::kind);
    let first = referrers.into_iter().take(MOST_ATTACHMENTS);
    Some(first.map(|referrer| referrer.digest.to_string()).collect())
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
