//! `/api/verdict`: the verdict a pull of a reference, a tag or a digest, from one repository
//! would meet.

use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use time::OffsetDateTime;
use utoipa::{IntoParams, OpenApi};
use vauban_identity_contract::{EXCHANGE_THE_SECRET, Identity, Sessions, is_token_secret};
use vauban_intel::contract::ComparedComponents;
use vauban_registry::contract::{PromotionTargets, PulledPlacements};

use super::artefact_verdicts::{RepositoryVerdictView, unknown};
use super::denials::{Problem, caller, problem};
use crate::application::port::{Attachments, ForeseeJudgement, WaiverAccess};
use crate::application::{VerdictReading, verdict_by_reference};

pub const VERDICT: &str = "/api/verdict";

/// The RFC 6570 template a client expands to read a verdict by reference.
pub const VERDICT_BY_REFERENCE: &str = "/api/verdict{?repository,reference}";

/// What the verdict route answers from.
pub struct VerdictByReferenceApi<P, J, B, W, T, C, S, I> {
    placements: P,
    judging: J,
    attachments: B,
    waivers: W,
    targets: T,
    compared: C,
    sessions: S,
    bearers: I,
}

impl<P, J, B, W, T, C, S, I> VerdictByReferenceApi<P, J, B, W, T, C, S, I> {
    #[expect(
        clippy::too_many_arguments,
        reason = "each is one thing the route answers from"
    )]
    pub fn new(
        placements: P,
        judging: J,
        attachments: B,
        waivers: W,
        targets: T,
        compared: C,
        sessions: S,
        bearers: I,
    ) -> Self {
        Self {
            placements,
            judging,
            attachments,
            waivers,
            targets,
            compared,
            sessions,
            bearers,
        }
    }
}

type Shared<P, J, B, W, T, C, S, I> = State<Arc<VerdictByReferenceApi<P, J, B, W, T, C, S, I>>>;

#[derive(Debug, Deserialize, IntoParams)]
pub(super) struct ReferenceQuery {
    /// The repository's name, slashes and all.
    repository: String,
    /// A tag, or a digest with `sha256:` and all.
    reference: String,
}

/// The token a client presented as `Authorization: Bearer`, if it presented one.
fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
}

fn token_invalid() -> Response {
    problem(
        StatusCode::UNAUTHORIZED,
        "urn:vauban:problem:token-invalid",
        "The bearer token names nobody: it expired, was revoked, or is not this install's.",
    )
}

fn token_not_exchanged() -> Response {
    problem(
        StatusCode::UNAUTHORIZED,
        "urn:vauban:problem:token-not-exchanged",
        EXCHANGE_THE_SECRET,
    )
}

fn unavailable() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:vauban:problem:verdict-unavailable",
        "The verdict cannot be read for now.",
    )
}

#[utoipa::path(
    get,
    path = "/api/verdict",
    operation_id = "read_verdict_by_reference",
    tag = "artefacts",
    params(ReferenceQuery),
    responses(
        (status = 200, description = "The verdict a pull of the reference from the repository would meet", body = RepositoryVerdictView),
        (status = 401, description = "A bearer token that names nobody, or a token's secret sent as one: `token-not-exchanged` says to exchange it at /v2/token", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "The repository holds nothing the caller may read under this reference", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "The verdict cannot be read for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn read<P, J, B, W, T, C, S, I>(
    State(api): Shared<P, J, B, W, T, C, S, I>,
    Query(query): Query<ReferenceQuery>,
    headers: HeaderMap,
) -> Response
where
    P: PulledPlacements,
    J: ForeseeJudgement,
    B: Attachments,
    W: WaiverAccess,
    T: PromotionTargets,
    C: ComparedComponents,
    S: Sessions,
    I: Identity,
{
    let caller = match bearer(&headers) {
        Some(token) => match api.bearers.resolve(token).await {
            Ok(Some(caller)) => caller,
            Ok(None) if is_token_secret(token) => return token_not_exchanged(),
            Ok(None) => return token_invalid(),
            Err(error) => {
                tracing::error!(%error, "who a bearer token names could not be told");
                return unavailable();
            }
        },
        None => match caller(&api.sessions, &headers).await {
            Ok(caller) => caller,
            Err(()) => return unavailable(),
        },
    };
    let judged = verdict_by_reference(
        &api.placements,
        &VerdictReading {
            judging: &api.judging,
            attachments: &api.attachments,
            access: &api.waivers,
            targets: &api.targets,
            compared: &api.compared,
        },
        &caller,
        &query.repository,
        &query.reference,
        OffsetDateTime::now_utc(),
    )
    .await;
    match judged {
        Ok(Some(verdict)) => Json(RepositoryVerdictView::from(verdict)).into_response(),
        Ok(None) => unknown(),
        Err(error) => {
            tracing::error!(%error, "a verdict could not be read by reference");
            unavailable()
        }
    }
}

pub fn verdict_by_reference_router<P, J, B, W, T, C, S, I>(
    api: VerdictByReferenceApi<P, J, B, W, T, C, S, I>,
) -> Router
where
    P: PulledPlacements + 'static,
    J: ForeseeJudgement + 'static,
    B: Attachments + 'static,
    W: WaiverAccess + 'static,
    T: PromotionTargets + 'static,
    C: ComparedComponents + 'static,
    S: Sessions + 'static,
    I: Identity + 'static,
{
    Router::new()
        .route(VERDICT, get(read::<P, J, B, W, T, C, S, I>))
        .with_state(Arc::new(api))
}

#[derive(OpenApi)]
#[openapi(paths(read))]
pub(super) struct VerdictByReferenceDocument;
