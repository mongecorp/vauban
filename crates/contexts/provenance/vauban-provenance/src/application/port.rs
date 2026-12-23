use std::future::Future;

use time::OffsetDateTime;
use vauban_registry::contract::{ArtefactIngested, ManifestCursor, PlacementsError};
use vauban_storage::contract::{Digest, DigestError};

use crate::contract::{
    AttachedProvenance, HeldUnder, KeyCheckedUpTo, ReadModelError, SignatureStanding,
};
use crate::domain::{
    Assurance, AttachedContent, KeyChecks, LevelsClaim, ProvenanceClaim, SignatureAlgorithms,
    SignatureRefusal, Signer, TrustPolicy, VerifiedSignature,
};

/// Keeps what an ingested attestation claims of its subject's provenance, once however often
/// it is delivered.
pub trait RecordProvenance: Send + Sync {
    fn record(
        &self,
        ingested: &ArtefactIngested,
    ) -> impl Future<Output = Result<(), ProvenanceFailure>> + Send;
}

/// A sigstore bundle pushed as a referrer, and the artefact it is of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachedBundle {
    pub subject: Digest,
    pub digest: Digest,
    pub content: Vec<u8>,
}

/// The layers of a manifest presenting itself as signatures or attestations, each read whole or
/// `None` past the bound, and the subject it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachedLayers {
    pub subject: Option<Digest>,
    pub layers: Vec<Option<Vec<u8>>>,
}

/// Reads a pushed manifest for the attestation it carries.
pub trait Attestations: Send + Sync {
    /// The layers of a manifest whose layers or artifact type present it as signatures or
    /// attestations; `None` for any other.
    fn attached_layers(
        &self,
        digest: &Digest,
        media_type: &str,
    ) -> impl Future<Output = Result<Option<AttachedLayers>, AttestationError>> + Send;

    /// The bundle and subject of a referrer carrying a sigstore bundle, or `None` when the
    /// manifest is anything else.
    fn attached_bundle(
        &self,
        digest: &Digest,
        media_type: &str,
    ) -> impl Future<Output = Result<Option<AttachedBundle>, AttestationError>> + Send;

    /// Each signature the manifest carries under a tag cosign 2 stores an image's signatures
    /// under, for each such tag it has been pushed in `repository` under; none for any other.
    fn signed_under_tags(
        &self,
        repository: &str,
        digest: &Digest,
        media_type: &str,
    ) -> impl Future<Output = Result<Vec<TagSignature>, AttestationError>> + Send;
}

/// One signature cosign 2 stored under an image's tag, as its manifest carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagSignature {
    /// The image the tag names: only a claim until the signature's payload names it too.
    pub image: Digest,
    /// The manifest the tag points at.
    pub manifest: Digest,
    /// What tells this signature apart from every other the manifest carries.
    pub signature: Digest,
    /// The manifest as pushed, and the payload its signatures sign.
    pub manifest_content: Vec<u8>,
    pub payload: Vec<u8>,
}

/// Reads a signature back from the document it was kept from.
pub trait KeptDocuments: Send + Sync {
    fn bundle(
        &self,
        digest: &Digest,
    ) -> impl Future<Output = Result<Vec<u8>, AttestationError>> + Send;

    /// The signature `signature` over `image` that `manifest`, pushed under the image's tag,
    /// carries; none when it does not carry it.
    fn signature_under_tag(
        &self,
        image: &Digest,
        signature: &Digest,
        manifest: &Digest,
    ) -> impl Future<Output = Result<Option<TagSignature>, AttestationError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum AttestationError {
    #[error("the manifest {0} is not in the durable store")]
    Missing(Digest),
    #[error("the manifest {digest} is unreadable: {detail}")]
    Unreadable { digest: Digest, detail: String },
    #[error("the durable store is unavailable: {0}")]
    StoreUnavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// What checking a signature against a trusted root came to, and which root it was checked
/// against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureCheck {
    pub trusted_root: String,
    /// What the form the signature came in offers to vouch that it was logged.
    pub assurance: Assurance,
    pub outcome: Result<VerifiedSignature, SignatureRefusal>,
}

/// Checks a signature bundle over an artefact against the trusted root alone, whoever signed.
pub trait SignatureChecks: Send + Sync {
    /// The digest of the trusted root signatures are checked against.
    fn trusted_root(&self) -> &str;

    /// Who signed `subject`, or why the signature does not hold; none when the bundle is no
    /// signature at all. A verified signer is not yet trusted: that is policy's to decide.
    fn checked(
        &self,
        bundle: &[u8],
        subject: &Digest,
    ) -> impl Future<Output = Option<SignatureCheck>> + Send;

    /// Who signed the attestation `bundle` holds about `subject`, or why its signature does not
    /// hold. A verified signer is not yet trusted: that is policy's to decide.
    fn checked_attestation(
        &self,
        bundle: &[u8],
        subject: &Digest,
    ) -> impl Future<Output = SignatureCheck> + Send;

    /// What a signature cosign 2 stored under an image's tag comes to.
    fn checked_under_tag(
        &self,
        signed: &TagSignature,
    ) -> impl Future<Output = SignatureCheck> + Send;

    /// Whether `signed` was made with the PEM public `key`.
    fn is_signed_with(&self, signed: &KeySigned<'_>, key: &str) -> bool;
}

/// A signature made with a key, as the document it was read from carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySigned<'a> {
    Bundle {
        bundle: &'a [u8],
        subject: &'a Digest,
    },
    UnderTag(&'a TagSignature),
}

/// What checking a signature made with a key against one declared key came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyCheck {
    pub key_fingerprint: String,
    pub key_algorithm: &'static str,
    pub is_verified: bool,
}

/// Where signatures made with a key are read, and what checking them against keys came to kept.
pub trait KeySignatures: Send + Sync {
    /// The PEM public keys the trust in force of any repository declares.
    fn keys_in_force(&self) -> impl Future<Output = Result<Vec<String>, RecordsError>> + Send;

    /// Up to `limit` signatures made with a key, those after `after`, not yet checked against
    /// each key fingerprinted in `in_force`, each with the fingerprints it was checked against.
    fn signed_with_a_key(
        &self,
        in_force: &[String],
        after: Option<&KeyCheckedUpTo>,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<(RefusedSignature, Vec<String>)>, RecordsError>> + Send;

    /// Keeps each check of the signature `signature` over `subject`, in one transaction, moving
    /// the artefact's revision when one was not kept before; a check saying the key made it takes
    /// the place of one saying it did not. One kept without its key's algorithm takes it, which
    /// moves none.
    fn keep_key_checks(
        &self,
        subject: &Digest,
        signature: &Digest,
        checks: &[KeyCheck],
    ) -> impl Future<Output = Result<(), RecordsError>> + Send;
}

/// How far `maintain` has read again the bundles kept before one made with a key was told apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyBundleReading {
    pub began_at: OffsetDateTime,
    pub pass: Pass,
    /// The last signature looked at; none before the first.
    pub after: Option<KeyCheckedUpTo>,
    pub is_done: bool,
}

/// The bundles kept before one made with a key was told apart, refused for another reason.
pub trait BundlesKeptBefore: Send + Sync {
    fn key_bundle_reading(
        &self,
    ) -> impl Future<Output = Result<Option<KeyBundleReading>, RecordsError>> + Send;

    fn keep_key_bundle_reading(
        &self,
        reading: &KeyBundleReading,
    ) -> impl Future<Output = Result<(), RecordsError>> + Send;

    /// Up to `limit` bundles, those after `after`, refused for a reason a bundle made with a key
    /// was given before it was told apart.
    fn refused_before(
        &self,
        after: Option<&KeyCheckedUpTo>,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<RefusedSignature>, RecordsError>> + Send;

    /// Keeps `refused` as made with a key, moving its artefact's revision; whether it changed.
    fn tell_apart_as_made_with_a_key(
        &self,
        refused: &RefusedSignature,
    ) -> impl Future<Output = Result<bool, RecordsError>> + Send;
}

/// Asks for the next page of key checks, due once what was pushed meanwhile has gone first.
pub trait KeyCheckPages: Send + Sync {
    fn continue_after(
        &self,
        last: &KeyCheckedUpTo,
    ) -> impl Future<Output = Result<(), RecordsError>> + Send;
}

/// Where claims are kept, with the revision they move.
pub trait ProvenanceRecords: Send + Sync {
    /// All of it in one transaction, with how the attestation's signature checked; a claim already
    /// kept from this attestation takes only a check it was not kept with, or its algorithms, which
    /// move no revision.
    fn keep(
        &self,
        subject: &Digest,
        attestation: &Digest,
        bundle: &Digest,
        claim: &ProvenanceClaim,
        check: &SignatureCheck,
    ) -> impl Future<Output = Result<(), RecordsError>> + Send;

    /// As `keep`, for the levels a verification summary claims.
    fn keep_levels(
        &self,
        subject: &Digest,
        attestation: &Digest,
        claim: &LevelsClaim,
    ) -> impl Future<Output = Result<(), RecordsError>> + Send;

    /// What `manifest` holds, kept once: what is read of it first stands.
    fn keep_attached_content(
        &self,
        manifest: &Digest,
        content: &AttachedContent,
    ) -> impl Future<Output = Result<(), RecordsError>> + Send;
}

/// Where signatures are kept, with the revision they move.
pub trait SignatureRecords: Send + Sync {
    /// All of it in one transaction; a signature already kept takes only the algorithms it was not
    /// kept with, which move no revision.
    fn keep_signature(
        &self,
        subject: &Digest,
        signature: &Digest,
        bundle: &Digest,
        check: &SignatureCheck,
    ) -> impl Future<Output = Result<(), RecordsError>> + Send;
}

/// A signature kept as refused, the artefact it is over and the document it was read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedSignature {
    pub subject: Digest,
    pub signature: Digest,
    /// Its bundle, or the manifest pushed under its image's tag when it rests on the log's promise.
    pub document: Digest,
    pub assurance: Assurance,
}

/// Where the signatures an earlier trusted root refused are read, and judged again.
pub trait RefusedSignatures: Send + Sync {
    /// Up to `limit` signatures, those after `after`, that a root other than `trusted_root`
    /// refused because it did not know their log or their authority.
    fn refused_as_unknown(
        &self,
        trusted_root: &str,
        after: Option<&RefusedSignature>,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<RefusedSignature>, RecordsError>> + Send;

    /// Replaces what `refused` came to, moving the artefact's revision when that is not the same
    /// refusal; whether it moved. One no longer refused as unknown is left alone.
    fn judge_again(
        &self,
        refused: &RefusedSignature,
        check: &SignatureCheck,
    ) -> impl Future<Output = Result<bool, RecordsError>> + Send;
}

/// A SLSA provenance an earlier trusted root refused because it did not know its log or its
/// authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedProvenance {
    pub subject: Digest,
    pub attestation: Digest,
    pub bundle: Digest,
}

/// Where the provenances an earlier trusted root refused are read, and judged again.
pub trait RefusedProvenances: Send + Sync {
    /// Up to `limit` provenances, those after `after`, that a root other than `trusted_root`
    /// refused because it did not know their log or their authority.
    fn refused_provenances(
        &self,
        trusted_root: &str,
        after: Option<&RefusedProvenance>,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<RefusedProvenance>, RecordsError>> + Send;

    /// Replaces what `refused` came to, moving the artefact's revision when that is not the same
    /// refusal; whether it moved. One no longer refused as unknown is left alone.
    fn judge_provenance_again(
        &self,
        refused: &RefusedProvenance,
        check: &SignatureCheck,
    ) -> impl Future<Output = Result<bool, RecordsError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum CheckedAgainError {
    #[error(transparent)]
    Document(#[from] AttestationError),
    #[error(transparent)]
    Records(#[from] RecordsError),
}

#[derive(Debug, thiserror::Error)]
#[error("the provenance records are unavailable: {0}")]
pub struct RecordsError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

#[derive(Debug, thiserror::Error)]
pub enum ProvenanceFailure {
    #[error("not a digest: {0}")]
    Digest(#[from] DigestError),
    #[error(transparent)]
    Attestation(#[from] AttestationError),
    #[error(transparent)]
    Records(#[from] RecordsError),
    #[error("which repositories hold the attestation cannot be read: {0}")]
    Placements(#[from] PlacementsError),
}

impl ProvenanceFailure {
    /// Retrying cannot help: the event names no digest, or the manifest is unreadable or gone.
    pub fn is_permanent(&self) -> bool {
        matches!(
            self,
            Self::Digest(_)
                | Self::Attestation(
                    AttestationError::Missing(_) | AttestationError::Unreadable { .. }
                )
        )
    }
}

/// Each repository's trust policy, one version after another.
pub trait TrustPolicies: Send + Sync {
    /// The policy in force; `TrustPolicy::none` for a repository that declared none.
    fn current(
        &self,
        repository: uuid::Uuid,
    ) -> impl Future<Output = Result<TrustPolicy, TrustPoliciesError>> + Send;

    /// Keeps `policy` as the version after the one in force, and says the repository named
    /// `repository` trusts anew; superseded if that is not its version.
    fn keep(
        &self,
        policy: &TrustPolicy,
        repository: &str,
    ) -> impl Future<Output = Result<(), TrustPoliciesError>> + Send;
}

/// One version of a repository's trust, by the keys it keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptKeys {
    pub repository: uuid::Uuid,
    pub version: i64,
    pub keys: Vec<String>,
}

/// The keys every version of every repository's trust keeps, as they were kept.
pub trait KeptTrustKeys: Send + Sync {
    /// Up to `limit` versions, those after `after` by repository then version.
    fn kept_keys(
        &self,
        after: Option<&KeptKeys>,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<KeptKeys>, TrustPoliciesError>> + Send;

    /// Keeps `keys` in place of what that version kept, nothing else of it changed.
    fn rewrite_keys(
        &self,
        rewritten: &KeptKeys,
    ) -> impl Future<Output = Result<(), TrustPoliciesError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum TrustPoliciesError {
    #[error("the trust policy changed meanwhile")]
    Superseded,
    #[error("the trust policies are unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// How an artefact's verified signatures stand under the trust a declared repository keeps.
pub trait KeptSignatureStandings: Send + Sync {
    fn kept_standing(
        &self,
        held: &HeldUnder,
    ) -> impl Future<Output = Result<SignatureStanding, ReadModelError>> + Send;
}

/// A provenance kept for an artefact: what it claims, and whether its signature verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptProvenance {
    /// Those its signature rests on; none while they are not read yet, or where it does not verify.
    pub algorithms: Option<SignatureAlgorithms>,
    pub attestation_digest: String,
    pub builder: String,
    pub source: String,
    pub signature: ProvenanceSignature,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProvenanceSignature {
    Verified(Signer),
    /// Why, in words.
    Unverified(String),
    /// Kept before signatures were checked; it is checked when it is read again.
    Unchecked,
}

/// Each provenance kept for an artefact, by attestation digest.
pub trait KeptProvenances: Send + Sync {
    fn kept(
        &self,
        artefact: &str,
    ) -> impl Future<Output = Result<Vec<KeptProvenance>, ReadModelError>> + Send;
}

/// Whether what was pushed of an artefact has been read for what is attached to it.
pub trait IngestionSettlements: Send + Sync {
    fn is_settled(
        &self,
        artefact: &str,
    ) -> impl Future<Output = Result<bool, ReadModelError>> + Send;
}

/// A signature kept for an artefact: its own digest, the document it was read from, and what
/// checking it came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptSignature {
    pub signature_digest: String,
    pub bundle_digest: String,
    pub check: KeptCheck,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeptCheck {
    /// Keyless, and verified against the trusted root, whoever signed it.
    Verified {
        signer: Signer,
        logged_at: OffsetDateTime,
        assurance: Assurance,
    },
    /// Made with a key, and checked against each key in force as said.
    WithKey(KeyChecks),
    Refused(SignatureRefusal),
}

/// The signatures kept for an artefact.
pub trait KeptSignatures: Send + Sync {
    fn kept_signatures(
        &self,
        artefact: &str,
    ) -> impl Future<Output = Result<Vec<KeptSignature>, ReadModelError>> + Send;
}

/// Each provenance kept for an artefact, as it stands under the trust of the repository holding it.
pub trait KeptProvenanceStandings: Send + Sync {
    fn kept_provenances(
        &self,
        held: &HeldUnder,
    ) -> impl Future<Output = Result<Vec<AttachedProvenance>, ReadModelError>> + Send;
}

/// The names of the repositories the registry declared.
pub trait RepositoryNames: Send + Sync {
    /// The name of the declared repository `authority`; none when none is declared under it.
    fn name_of(
        &self,
        authority: uuid::Uuid,
    ) -> impl Future<Output = Result<Option<String>, RepositoriesUnavailable>> + Send;
}

/// The repositories the registry declared, by name.
pub trait RepositoryAuthorities: Send + Sync {
    /// The declared repository named `name`; none when no repository is declared under it.
    fn authority_named(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<Option<uuid::Uuid>, RepositoriesUnavailable>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the repositories are unavailable: {0}")]
pub struct RepositoriesUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// How far `maintain` has read what was attached to images before Vauban read it on its push.
pub trait AttachedReadings: Send + Sync {
    /// The reading under way or last done; none before the first.
    fn reading(&self)
    -> impl Future<Output = Result<Option<AttachedReading>, RecordsError>> + Send;

    fn keep(
        &self,
        reading: &AttachedReading,
    ) -> impl Future<Output = Result<(), RecordsError>> + Send;
}

/// One pass over every held manifest, and where it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttachedReading {
    /// When the first pass began.
    pub began_at: OffsetDateTime,
    pub pass: Pass,
    /// The last manifest looked at; none before the first.
    pub after: Option<ManifestCursor>,
    pub is_done: bool,
}

/// The first pass reads what was held before the upgrade; the second, what an older `work` still
/// running beside it passed over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pass {
    First,
    Second,
}
