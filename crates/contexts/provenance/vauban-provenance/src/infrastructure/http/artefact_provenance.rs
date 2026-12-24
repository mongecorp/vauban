//! `/api/artefacts/{digest}/provenance`: the SLSA provenances attached to an artefact the caller
//! may read, what they claim, and whether their signature verifies.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use utoipa::ToSchema;
use vauban_identity_contract::{Caller, Sessions};
use vauban_long_reads::stopped;
use vauban_registry::contract::ArtefactPlacements;
use vauban_storage::contract::Digest;

use super::repository_trust::{Problem, problem};
use crate::application::port::{KeptProvenance, KeptProvenances, ProvenanceSignature};
use crate::application::{ArtefactProvenance, artefact_provenance};
use crate::contract::AttachmentsReading;

pub const ARTEFACT_PROVENANCE: &str = "/api/artefacts/{digest}/provenance";

/// What the provenance route answers from: where the caller may read the artefact, the
/// provenances kept for it, and who is calling.
pub struct ArtefactProvenanceApi<P, K, S> {
    placements: P,
    kept: K,
    sessions: S,
}

impl<P, K, S> ArtefactProvenanceApi<P, K, S> {
    pub fn new(placements: P, kept: K, sessions: S) -> Self {
        Self {
            placements,
            kept,
            sessions,
        }
    }
}

type Shared<P, K, S> = State<Arc<ArtefactProvenanceApi<P, K, S>>>;

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ArtefactProvenanceView {
    reading: ProvenanceReading,
    /// Those attached in a repository the caller may read; none unless `reading` is `read`.
    attestations: Vec<AttestationView>,
}

/// How far the artefact's provenance is read.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ProvenanceReading {
    Read,
    /// What was pushed is not read for its provenance yet, or what was kept is not checked yet.
    NotReadYet,
    /// An npm or Maven package, whose provenance Vauban does not read.
    NeverReadForThisKind,
}

/// A SLSA provenance attached to the artefact: what it claims, and whether its signature
/// verifies against the trusted root.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AttestationView {
    #[schema(example = "sha256:9b8a7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b")]
    digest: String,
    builder: ClaimedNameView,
    source: ClaimedNameView,
    verifies: bool,
    /// Who signed it; present when it verifies.
    #[serde(skip_serializing_if = "Option::is_none")]
    signed_by: Option<SignerView>,
    /// Present when it does not verify: a sentence.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "It is about another artefact.")]
    not_verified_because: Option<String>,
}

/// A builder or source as the provenance names it, in full. Verifying says who signed the
/// provenance, not that anyone trusts what it names.
#[derive(Debug, Serialize, ToSchema)]
pub struct ClaimedNameView {
    #[schema(example = "https://github.com/acme/app")]
    name: String,
    /// The name as a link; present when the provenance verifies and the name is an `https`
    /// address.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "https://github.com/acme/app")]
    href: Option<String>,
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

impl ClaimedNameView {
    fn of(name: String, verifies: bool) -> Self {
        let href = (verifies && name.starts_with("https://")).then(|| name.clone());
        Self { name, href }
    }
}

impl From<KeptProvenance> for AttestationView {
    fn from(kept: KeptProvenance) -> Self {
        let verifies = matches!(kept.signature, ProvenanceSignature::Verified(_));
        let (signed_by, not_verified_because) = match kept.signature {
            ProvenanceSignature::Verified(signer) => (
                Some(SignerView {
                    identity: signer.identity,
                    issuer: signer.issuer,
                }),
                None,
            ),
            ProvenanceSignature::Unverified(why) => (None, Some(sentence(&why))),
            ProvenanceSignature::Unchecked => (None, Some(sentence(NOT_CHECKED_YET))),
        };
        Self {
            digest: kept.attestation_digest,
            builder: ClaimedNameView::of(kept.builder, verifies),
            source: ClaimedNameView::of(kept.source, verifies),
            verifies,
            signed_by,
            not_verified_because,
        }
    }
}

const NOT_CHECKED_YET: &str = "its signature is not checked yet";

/// `why`, begun with a capital and ended with a full stop.
fn sentence(why: &str) -> String {
    let mut letters = why.chars();
    let begun: String = letters
        .next()
        .map(|first| first.to_uppercase().collect())
        .unwrap_or_default();
    format!("{begun}{}.", letters.as_str())
}

impl From<ArtefactProvenance> for ArtefactProvenanceView {
    fn from(provenance: ArtefactProvenance) -> Self {
        let (reading, kept) = match provenance {
            ArtefactProvenance::Read(kept) => (ProvenanceReading::Read, kept),
            ArtefactProvenance::NotReadYet => (ProvenanceReading::NotReadYet, Vec::new()),
            ArtefactProvenance::NeverReadForThisKind => {
                (ProvenanceReading::NeverReadForThisKind, Vec::new())
            }
        };
        Self {
            reading,
            attestations: kept.into_iter().map(AttestationView::from).collect(),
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
        "urn:vauban:problem:provenance-unavailable",
        "The artefact's provenance cannot be read for now.",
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
    path = ARTEFACT_PROVENANCE,
    operation_id = "read_artefact_provenance",
    tag = "artefacts",
    params(("digest" = String, Path, description = "The artefact's digest, `sha256:` and all")),
    responses(
        (status = 200, description = "The SLSA provenances attached to the artefact, and whether they verify", body = ArtefactProvenanceView),
        (status = 404, description = "No artefact the caller may read is known under this digest", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "The provenance cannot be read for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn read<P, K, S>(
    State(api): Shared<P, K, S>,
    Path(digest): Path<String>,
    headers: HeaderMap,
) -> Response
where
    P: ArtefactPlacements,
    K: KeptProvenances + AttachmentsReading,
    S: Sessions,
{
    let Ok(caller) = caller(&api.sessions, &headers).await else {
        return unavailable();
    };
    let caller = caller.unwrap_or_else(Caller::anonymous);
    let Ok(digest) = digest.parse::<Digest>() else {
        return unknown();
    };
    match artefact_provenance(&api.placements, &api.kept, &caller, &digest).await {
        Ok(Some(provenance)) => Json(ArtefactProvenanceView::from(provenance)).into_response(),
        Ok(None) => unknown(),
        Err(error) => {
            tracing::error!(%error, "an artefact's provenance could not be read");
            stopped(&error).unwrap_or_else(unavailable)
        }
    }
}

pub fn artefact_provenance_router<P, K, S>(api: ArtefactProvenanceApi<P, K, S>) -> Router
where
    P: ArtefactPlacements + 'static,
    K: KeptProvenances + AttachmentsReading + 'static,
    S: Sessions + 'static,
{
    Router::new()
        .route(ARTEFACT_PROVENANCE, get(read::<P, K, S>))
        .with_state(Arc::new(api))
}
