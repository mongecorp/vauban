//! `/api/verdict`: the verdict a pull of a reference, a tag or a digest, from one repository
//! would meet.

use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::{IntoParams, OpenApi, ToSchema};
use vauban_identity_contract::{EXCHANGE_THE_SECRET, Identity, Sessions, is_token_secret};
use vauban_intel::contract::ComparedComponents;
use vauban_policy_contract::{VerdictState, VerdictStates};
use vauban_registry::contract::{
    ImagesOfIndexes, ListedPlatform, PromotionTargets, PulledPlacements,
};

use super::artefact_verdicts::{RepositoryVerdictView, unknown};
use super::denials::{Affordance, Problem, caller, problem};
use crate::application::port::{Attachments, ForeseeJudgement, WaiverAccess};
use crate::application::{
    ImageVerdict, ListedReading, ReferenceVerdict, VerdictReading, verdict_by_reference,
};

pub const VERDICT: &str = "/api/verdict";

/// The RFC 6570 template a client expands to read a verdict by reference.
pub const VERDICT_BY_REFERENCE: &str = "/api/verdict{?repository,reference}";

/// What the verdict route answers from.
pub struct VerdictByReferenceApi<P, J, B, W, T, C, L, V, S, I> {
    placements: P,
    judging: J,
    attachments: B,
    waivers: W,
    targets: T,
    compared: C,
    images: L,
    states: V,
    sessions: S,
    bearers: I,
}

impl<P, J, B, W, T, C, L, V, S, I> VerdictByReferenceApi<P, J, B, W, T, C, L, V, S, I> {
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
        images: L,
        states: V,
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
            images,
            states,
            sessions,
            bearers,
        }
    }
}

type Shared<P, J, B, W, T, C, L, V, S, I> =
    State<Arc<VerdictByReferenceApi<P, J, B, W, T, C, L, V, S, I>>>;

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

/// The verdict a pull of a reference would meet; for an index, with the verdict of each image it
/// lists.
#[derive(Debug, Serialize, ToSchema)]
pub(super) struct ReferenceVerdictView {
    #[serde(flatten)]
    verdict: RepositoryVerdictView,
    /// Present for an index: each image it lists, in the order it lists them, with its platform and
    /// its own verdict.
    #[serde(skip_serializing_if = "Option::is_none")]
    images: Option<Vec<ImageVerdictView>>,
}

#[derive(Debug, Serialize, ToSchema)]
pub(super) struct ImageVerdictView {
    #[schema(example = "sha256:4f2a9c0e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e")]
    digest: String,
    /// Absent where the index names no platform for it.
    #[serde(skip_serializing_if = "Option::is_none")]
    platform: Option<PlatformView>,
    /// `compliant`, `non-compliant`, `unevaluable` or `pending`, as its kept verdict stands.
    #[schema(example = "non-compliant")]
    verdict: &'static str,
    affordances: ImageVerdictAffordances,
}

#[derive(Debug, Serialize, ToSchema)]
pub(super) struct PlatformView {
    #[schema(example = "linux")]
    os: String,
    #[schema(example = "arm64")]
    architecture: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "v8")]
    variant: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub(super) struct ImageVerdictAffordances {
    /// The image's whole verdict, as a pull of it from the repository asked would meet it.
    read: Affordance,
}

impl ReferenceVerdictView {
    fn of(judged: ReferenceVerdict, repository: &str, now: OffsetDateTime) -> Self {
        let is_judged_by_image = judged.is_judged_by_image();
        let verdict = RepositoryVerdictView::of(judged.verdict, now);
        let images = judged.images.map(|images| {
            images
                .into_iter()
                .map(|image| ImageVerdictView::of(image, repository))
                .collect()
        });
        Self {
            verdict: if is_judged_by_image {
                verdict.judged_by_image()
            } else {
                verdict
            },
            images,
        }
    }
}

impl ImageVerdictView {
    fn of(judged: ImageVerdict, repository: &str) -> Self {
        let digest = judged.image.digest.to_string();
        Self {
            affordances: ImageVerdictAffordances {
                read: Affordance {
                    method: "GET",
                    href: format!("{VERDICT}?repository={repository}&reference={digest}"),
                },
            },
            digest,
            platform: judged.image.platform.map(PlatformView::from),
            verdict: state(judged.state),
        }
    }
}

impl From<ListedPlatform> for PlatformView {
    fn from(platform: ListedPlatform) -> Self {
        Self {
            os: platform.os,
            architecture: platform.architecture,
            variant: platform.variant,
        }
    }
}

fn state(state: VerdictState) -> &'static str {
    match state {
        VerdictState::Compliant => "compliant",
        VerdictState::NonCompliant => "non-compliant",
        VerdictState::Unevaluable | VerdictState::GivenUp => "unevaluable",
        VerdictState::Pending => "pending",
        VerdictState::Attached => "attached",
    }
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
        (status = 200, description = "The verdict a pull of the reference from the repository would meet", body = ReferenceVerdictView),
        (status = 401, description = "A bearer token that names nobody, or a token's secret sent as one: `token-not-exchanged` says to exchange it at /v2/token", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "The repository holds nothing the caller may read under this reference", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "The verdict cannot be read for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn read<P, J, B, W, T, C, L, V, S, I>(
    State(api): Shared<P, J, B, W, T, C, L, V, S, I>,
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
    L: ImagesOfIndexes,
    V: VerdictStates,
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
    let now = OffsetDateTime::now_utc();
    let judged = verdict_by_reference(
        &api.placements,
        &VerdictReading {
            judging: &api.judging,
            attachments: &api.attachments,
            access: &api.waivers,
            targets: &api.targets,
            compared: &api.compared,
        },
        &ListedReading {
            images: &api.images,
            states: &api.states,
        },
        &caller,
        &query.repository,
        &query.reference,
        now,
    )
    .await;
    match judged {
        Ok(Some(verdict)) => {
            Json(ReferenceVerdictView::of(verdict, &query.repository, now)).into_response()
        }
        Ok(None) => unknown(),
        Err(error) => {
            tracing::error!(%error, "a verdict could not be read by reference");
            unavailable()
        }
    }
}

pub fn verdict_by_reference_router<P, J, B, W, T, C, L, V, S, I>(
    api: VerdictByReferenceApi<P, J, B, W, T, C, L, V, S, I>,
) -> Router
where
    P: PulledPlacements + 'static,
    J: ForeseeJudgement + 'static,
    B: Attachments + 'static,
    W: WaiverAccess + 'static,
    T: PromotionTargets + 'static,
    C: ComparedComponents + 'static,
    L: ImagesOfIndexes + 'static,
    V: VerdictStates + 'static,
    S: Sessions + 'static,
    I: Identity + 'static,
{
    Router::new()
        .route(VERDICT, get(read::<P, J, B, W, T, C, L, V, S, I>))
        .with_state(Arc::new(api))
}

#[derive(OpenApi)]
#[openapi(paths(read))]
pub(super) struct VerdictByReferenceDocument;
