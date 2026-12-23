//! `/api/artefacts/{digest}/signatures`: the signatures attached to an artefact the caller may
//! read, and whether each verifies.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use time::format_description::well_known::Rfc3339;
use utoipa::ToSchema;
use vauban_identity_contract::{Caller, Sessions};
use vauban_registry::contract::ArtefactPlacements;
use vauban_storage::contract::Digest;

use super::repository_trust::{Problem, problem};
use crate::application::port::{IngestionSettlements, KeptSignatures, TrustPolicies};
use crate::application::{
    ArtefactSignatures, AttachedSignature, NotVerifiedBecause, SignatureVerification,
    artefact_signatures,
};
use crate::domain::{Assurance, SignatureRefusal};

pub const ARTEFACT_SIGNATURES: &str = "/api/artefacts/{digest}/signatures";

/// What the signatures route answers from: where the caller may read the artefact, the
/// signatures kept for it, the trusts that declare keys, and who is calling.
pub struct ArtefactSignaturesApi<P, K, T, S> {
    placements: P,
    kept: K,
    trusts: T,
    sessions: S,
}

impl<P, K, T, S> ArtefactSignaturesApi<P, K, T, S> {
    pub fn new(placements: P, kept: K, trusts: T, sessions: S) -> Self {
        Self {
            placements,
            kept,
            trusts,
            sessions,
        }
    }
}

type Shared<P, K, T, S> = State<Arc<ArtefactSignaturesApi<P, K, T, S>>>;

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ArtefactSignaturesView {
    reading: SignatureReading,
    /// Those attached in a repository the caller may read; none unless `reading` is `read`.
    signatures: Vec<SignatureView>,
}

/// How far the artefact's signatures are read.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SignatureReading {
    Read,
    /// What was pushed is not read for its signatures yet, or one made with a key is not checked
    /// yet against a key a repository the caller may read trusts.
    NotReadYet,
    /// An npm or Maven package, whose signatures Vauban does not read.
    NeverReadForThisKind,
}

/// A signature attached to the artefact, and whether it verifies. Verifying says who signed it,
/// not that a repository trusts them.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SignatureView {
    #[schema(example = "sha256:9b8a7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b")]
    digest: String,
    verifies: bool,
    /// Who signed it, keyless; present when it verifies so.
    #[serde(skip_serializing_if = "Option::is_none")]
    signed_by: Option<SignerView>,
    /// The key it was made with; present when it verifies with a key a repository the caller may
    /// read trusts.
    #[serde(skip_serializing_if = "Option::is_none")]
    signed_with_key: Option<KeyView>,
    /// When the transparency log took it in; present with `signedBy`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "2026-12-01T08:59:30Z")]
    logged_at: Option<String>,
    /// What vouched that it was logged; present with `signedBy`.
    #[serde(skip_serializing_if = "Option::is_none")]
    proof: Option<LogProof>,
    /// Present when it does not verify: a sentence.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "It is about another artefact.")]
    not_verified_because: Option<String>,
}

/// The identity a keyless certificate names, and the issuer that vouched.
#[derive(Debug, Serialize, ToSchema)]
pub struct SignerView {
    #[schema(
        example = "https://github.com/acme/app/.github/workflows/release.yml@refs/heads/main"
    )]
    identity: String,
    #[schema(example = "https://token.actions.githubusercontent.com")]
    issuer: String,
}

/// A public key a repository's trust declares.
#[derive(Debug, Serialize, ToSchema)]
pub struct KeyView {
    #[schema(example = "sha256:921f1ae0c8e16057c4fd74ee4f55c678f5aece5f049b8ed4e6454e895f5a9577")]
    fingerprint: String,
    /// `ecdsa-p256`, `ecdsa-p384`, `ecdsa-p521`, `ed25519` or `rsa`.
    #[schema(example = "ecdsa-p256")]
    algorithm: &'static str,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum LogProof {
    /// A proof of inclusion, from a checkpoint the log signed down to the entry.
    InclusionProof,
    /// Only the log's signed promise to include the entry, as cosign 2 keeps under a tag.
    SignedPromise,
}

impl SignatureView {
    fn unverified(digest: String, why: &NotVerifiedBecause) -> Self {
        Self {
            digest,
            verifies: false,
            signed_by: None,
            signed_with_key: None,
            logged_at: None,
            proof: None,
            not_verified_because: Some(sentence(why).to_owned()),
        }
    }
}

impl From<AttachedSignature> for SignatureView {
    fn from(attached: AttachedSignature) -> Self {
        let digest = attached.digest;
        match attached.verification {
            SignatureVerification::SignedBy {
                signer,
                logged_at,
                assurance,
            } => Self {
                digest,
                verifies: true,
                signed_by: Some(SignerView {
                    identity: signer.identity,
                    issuer: signer.issuer,
                }),
                signed_with_key: None,
                logged_at: logged_at.format(&Rfc3339).ok(),
                proof: Some(match assurance {
                    Assurance::InclusionProof => LogProof::InclusionProof,
                    Assurance::SignedPromise => LogProof::SignedPromise,
                }),
                not_verified_because: None,
            },
            SignatureVerification::SignedWithKey(key) => Self {
                digest,
                verifies: true,
                signed_by: None,
                signed_with_key: Some(KeyView {
                    fingerprint: key.fingerprint,
                    algorithm: key.algorithm,
                }),
                logged_at: None,
                proof: None,
                not_verified_because: None,
            },
            SignatureVerification::NotVerified(why) => Self::unverified(digest, &why),
        }
    }
}

/// Why a signature does not verify, as a sentence a person reads.
fn sentence(why: &NotVerifiedBecause) -> &'static str {
    let refusal = match why {
        NotVerifiedBecause::SignedWithAKeyNoneTrusts => {
            return "It is signed with a key no repository you can read trusts.";
        }
        NotVerifiedBecause::Refused(refusal) => refusal,
    };
    match refusal {
        SignatureRefusal::NotABundle(_) => "It is not a Sigstore bundle Vauban can read.",
        SignatureRefusal::NotASignature | SignatureRefusal::NotAnAttestation => {
            "It is not a signature over the artefact."
        }
        SignatureRefusal::NotInTheLog => "It is not in the transparency log.",
        SignatureRefusal::UntimedEntry => {
            "Its log entry carries no time the transparency log signed."
        }
        SignatureRefusal::UnknownLog => {
            "It was logged by a transparency log the trusted root does not hold."
        }
        SignatureRefusal::UnknownAuthority => {
            "Its certificate comes from an authority the trusted root does not hold."
        }
        SignatureRefusal::OverAnotherArtefact(_) => "It is about another artefact.",
        SignatureRefusal::AmbiguousSigner => {
            "Its certificate does not name exactly one identity and one issuer."
        }
        SignatureRefusal::UntrustedSigner(_) | SignatureRefusal::Invalid(_) => {
            "It does not verify."
        }
        SignatureRefusal::SignedWithAKey => {
            "It is signed with a key no repository you can read trusts."
        }
    }
}

impl From<ArtefactSignatures> for ArtefactSignaturesView {
    fn from(signatures: ArtefactSignatures) -> Self {
        let (reading, attached) = match signatures {
            ArtefactSignatures::Read(attached) => (SignatureReading::Read, attached),
            ArtefactSignatures::NotReadYet => (SignatureReading::NotReadYet, Vec::new()),
            ArtefactSignatures::NeverReadForThisKind => {
                (SignatureReading::NeverReadForThisKind, Vec::new())
            }
        };
        Self {
            reading,
            signatures: attached.into_iter().map(SignatureView::from).collect(),
        }
    }
}

/// One answer for an artefact never held and one the caller may read nowhere.
fn unknown() -> Response {
    problem(
        StatusCode::NOT_FOUND,
        "urn:vauban:problem:artefact-unknown",
        "No artefact you may read is known under this name.",
    )
}

fn unavailable() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:vauban:problem:signatures-unavailable",
        "The artefact's signatures cannot be read for now.",
    )
}

/// The caller the session names; none when the request carries no session.
async fn caller(sessions: &impl Sessions, headers: &HeaderMap) -> Result<Option<Caller>, ()> {
    let Some(cookies) = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
    else {
        return Ok(None);
    };
    sessions.caller(cookies).await.map_err(|_| ())
}

#[utoipa::path(
    get,
    path = ARTEFACT_SIGNATURES,
    operation_id = "read_artefact_signatures",
    tag = "artefacts",
    params(("digest" = String, Path, description = "The artefact's digest, `sha256:` and all")),
    responses(
        (status = 200, description = "The signatures attached to the artefact, and whether each verifies", body = ArtefactSignaturesView),
        (status = 404, description = "No artefact the caller may read is known under this digest", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "The signatures cannot be read for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn read<P, K, T, S>(
    State(api): Shared<P, K, T, S>,
    Path(digest): Path<String>,
    headers: HeaderMap,
) -> Response
where
    P: ArtefactPlacements,
    K: KeptSignatures + IngestionSettlements,
    T: TrustPolicies,
    S: Sessions,
{
    let Ok(caller) = caller(&api.sessions, &headers).await else {
        return unavailable();
    };
    let caller = caller.unwrap_or_else(Caller::anonymous);
    let Ok(digest) = digest.parse::<Digest>() else {
        return unknown();
    };
    match artefact_signatures(&api.placements, &api.kept, &api.trusts, &caller, &digest).await {
        Ok(Some(signatures)) => Json(ArtefactSignaturesView::from(signatures)).into_response(),
        Ok(None) => unknown(),
        Err(error) => {
            tracing::error!(%error, "an artefact's signatures could not be read");
            unavailable()
        }
    }
}

pub fn artefact_signatures_router<P, K, T, S>(api: ArtefactSignaturesApi<P, K, T, S>) -> Router
where
    P: ArtefactPlacements + 'static,
    K: KeptSignatures + IngestionSettlements + 'static,
    T: TrustPolicies + 'static,
    S: Sessions + 'static,
{
    Router::new()
        .route(ARTEFACT_SIGNATURES, get(read::<P, K, T, S>))
        .with_state(Arc::new(api))
}
