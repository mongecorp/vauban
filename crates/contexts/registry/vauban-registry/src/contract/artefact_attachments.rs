use std::future::Future;

use uuid::Uuid;
use vauban_storage::contract::Digest;

use super::PlacementsError;

/// The most attachments of one artefact told of.
pub const MOST_ATTACHMENTS: usize = 64;

/// What the artifact type of a signature or of an attestation starts with.
pub const SIGNED_KINDS: [&str; 4] = [
    "application/vnd.dev.cosign.",
    "application/vnd.dev.sigstore.bundle",
    "application/vnd.dsse.envelope.v1+json",
    "application/vnd.in-toto+json",
];

/// The signatures and attestations held beside an artefact.
pub trait ArtefactAttachments: Send + Sync {
    /// Those attached to `digest` in a repository that holds it, as referrers or under the tags
    /// cosign 2 stores them under: the first [`MOST_ATTACHMENTS`] by digest.
    fn attached_to(
        &self,
        digest: &Digest,
    ) -> impl Future<Output = Result<Vec<Digest>, PlacementsError>> + Send;

    /// Every manifest referring to `digest` in a repository that holds it, of whatever kind: the
    /// first [`MOST_ATTACHMENTS`] by digest.
    fn referring_to(
        &self,
        digest: &Digest,
    ) -> impl Future<Output = Result<Vec<Digest>, PlacementsError>> + Send;

    /// Whether an upstream could not be asked what is attached to `digest`, where it is held under
    /// `authority`.
    fn are_to_ask(
        &self,
        digest: &Digest,
        authority: Uuid,
    ) -> impl Future<Output = Result<bool, PlacementsError>> + Send;
}

/// Which of many held manifests refer to another, and so are listed nowhere on their own.
pub trait HeldReferrers: Send + Sync {
    /// Whether each of `held`, a repository's name and a digest, is one there, in the order asked.
    fn are_referrers(
        &self,
        held: &[(&str, &Digest)],
    ) -> impl Future<Output = Result<Vec<bool>, PlacementsError>> + Send;
}
