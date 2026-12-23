//! The signatures attached to an artefact, for a caller who may read it somewhere.

use std::collections::BTreeMap;

use time::OffsetDateTime;
use vauban_identity_contract::Caller;
use vauban_registry::contract::{
    ArtefactPlacements, MAVEN_JAR, NPM_TARBALL, Placement, PlacementsError,
};
use vauban_storage::contract::{Digest, DigestError};

use super::port::{KeptCheck, KeptSignature, KeptSignatures, TrustPolicies, TrustPoliciesError};
use crate::contract::{AttachmentsReading, ReadModelError};
use crate::domain::{Assurance, KeyChecks, KeyDescription, SignatureRefusal, Signer, described};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtefactSignatures {
    /// Those attached in a repository the caller may read.
    Read(Vec<AttachedSignature>),
    /// What was pushed is not read for its signatures yet, or a signature made with a key is not
    /// checked yet against a key a repository the caller may read trusts.
    NotReadYet,
    /// Signatures are read for images alone; an npm or Maven package's never are.
    NeverReadForThisKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachedSignature {
    pub digest: String,
    pub verification: SignatureVerification,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureVerification {
    SignedBy {
        signer: Signer,
        logged_at: OffsetDateTime,
        assurance: Assurance,
    },
    /// Made with a key a repository the caller may read trusts.
    SignedWithKey(KeyDescription),
    NotVerified(NotVerifiedBecause),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotVerifiedBecause {
    Refused(SignatureRefusal),
    /// Made with a key, though with none a repository the caller may read trusts.
    SignedWithAKeyNoneTrusts,
}

#[derive(Debug, thiserror::Error)]
pub enum ArtefactSignaturesError {
    #[error(transparent)]
    Placements(#[from] PlacementsError),
    #[error(transparent)]
    Signatures(#[from] ReadModelError),
    #[error(transparent)]
    Trusts(#[from] TrustPoliciesError),
    #[error("a kept signature is named by no digest: {0}")]
    Signature(#[from] DigestError),
}

/// None alike when the caller may read the artefact nowhere and when no repository holds it.
pub async fn artefact_signatures(
    placements: &impl ArtefactPlacements,
    kept: &(impl KeptSignatures + AttachmentsReading),
    trusts: &impl TrustPolicies,
    caller: &Caller,
    digest: &Digest,
) -> Result<Option<ArtefactSignatures>, ArtefactSignaturesError> {
    let readable = placements.readable(caller, digest).await?;
    if readable.is_empty() {
        return Ok(None);
    }
    let is_a_package = readable
        .iter()
        .any(|placement| [NPM_TARBALL, MAVEN_JAR].contains(&placement.media_type.as_str()));
    if is_a_package {
        return Ok(Some(ArtefactSignatures::NeverReadForThisKind));
    }
    let artefact = digest.to_string();
    if kept.is_any_unread(std::slice::from_ref(digest)).await? {
        return Ok(Some(ArtefactSignatures::NotReadYet));
    }
    let keys = keys_trusted_where_readable(trusts, &readable).await?;
    let mut attached = Vec::new();
    for signature in kept.kept_signatures(&artefact).await? {
        if !is_readable(placements, caller, &signature).await? {
            continue;
        }
        let Some(verification) = verification(signature.check, &keys) else {
            return Ok(Some(ArtefactSignatures::NotReadYet));
        };
        attached.push(AttachedSignature {
            digest: signature.signature_digest,
            verification,
        });
    }
    Ok(Some(ArtefactSignatures::Read(attached)))
}

/// Each key the trust of a repository holding the artefact readably declares, by fingerprint.
async fn keys_trusted_where_readable(
    trusts: &impl TrustPolicies,
    readable: &[Placement],
) -> Result<BTreeMap<String, KeyDescription>, TrustPoliciesError> {
    let mut keys = BTreeMap::new();
    for placement in readable {
        let trust = trusts.current(placement.authority).await?;
        for description in trust.keys.iter().filter_map(|key| described(key)) {
            keys.insert(description.fingerprint.clone(), description);
        }
    }
    Ok(keys)
}

/// Whether the caller may read the signature, or the document it was read from.
async fn is_readable(
    placements: &impl ArtefactPlacements,
    caller: &Caller,
    signature: &KeptSignature,
) -> Result<bool, ArtefactSignaturesError> {
    for attached in [&signature.signature_digest, &signature.bundle_digest] {
        if !placements
            .readable(caller, &attached.parse()?)
            .await?
            .is_empty()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// What checking a signature came to against `keys`; none while it is not checked against one.
fn verification(
    check: KeptCheck,
    keys: &BTreeMap<String, KeyDescription>,
) -> Option<SignatureVerification> {
    match check {
        KeptCheck::Verified {
            signer,
            logged_at,
            assurance,
        } => Some(SignatureVerification::SignedBy {
            signer,
            logged_at,
            assurance,
        }),
        KeptCheck::WithKey(checks) => with_key(&checks, keys),
        KeptCheck::Refused(refusal) => Some(SignatureVerification::NotVerified(
            NotVerifiedBecause::Refused(refusal),
        )),
    }
}

fn with_key(
    checks: &KeyChecks,
    keys: &BTreeMap<String, KeyDescription>,
) -> Option<SignatureVerification> {
    let verified = keys
        .iter()
        .find(|(fingerprint, _)| checks.is_verified_with(fingerprint));
    if let Some((_, description)) = verified {
        return Some(SignatureVerification::SignedWithKey(description.clone()));
    }
    if keys
        .keys()
        .any(|fingerprint| !checks.is_checked_against(fingerprint))
    {
        return None;
    }
    Some(SignatureVerification::NotVerified(
        NotVerifiedBecause::SignedWithAKeyNoneTrusts,
    ))
}
