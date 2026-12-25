//! `/api/artefacts/{digest}/composition`: what an artefact the caller may read is made of.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use utoipa::ToSchema;
use vauban_identity_contract::Sessions;
use vauban_long_reads::stopped;
use vauban_registry::contract::ArtefactPlacements;
use vauban_storage::contract::Digest;

use super::ArtefactCompositionApi;
use super::lineage::{Problem, caller};
use crate::application::{ArtefactComposition, artefact_composition};
use crate::contract::{
    ArtefactCompositions, AwaitedCompositions, CompositionQuality, Licence, Occurrence,
    PartialReason, Uncomposed, UnknownReason,
};

pub const PATH: &str = "/api/artefacts/{digest}/composition";

type Shared<P, C, N, S> = State<Arc<ArtefactCompositionApi<P, C, N, S>>>;

/// What an artefact is made of. An empty list of components is only ever a claim when
/// `quality` is `complete`.
#[derive(Debug, Serialize, ToSchema)]
pub struct ArtefactCompositionView {
    /// `complete`, `partial` or `unknown` once recorded, `pending` until then. Nothing will be
    /// recorded of the others: `given-up`, `per-image` for an image index, whose images are each
    /// read on their own, and `not-read` for what Vauban reads nothing inside.
    #[schema(example = "complete")]
    quality: &'static str,
    /// Why nothing can be claimed, when unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    unknown: Option<UnknownCompositionView>,
    /// Each record that could not be read, when partial.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    partial: Vec<UnreadRecordView>,
    components: Vec<ComponentView>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct UnknownCompositionView {
    /// `no-package-database`, `unreadable-database`, `unsupported-database`, `limit-crossed`,
    /// `escapes-root`, `unreadable-layer` or `unreadable-manifest`.
    #[schema(example = "limit-crossed")]
    reason: &'static str,
    #[schema(example = "Reading layer sha256:9b0a… crossed the entry count limit.")]
    explanation: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct UnreadRecordView {
    #[schema(example = "var/lib/dpkg/status")]
    path: String,
    detail: String,
}

/// A component at one path of the artefact; one per path, never merged.
#[derive(Debug, Serialize, ToSchema)]
pub struct ComponentView {
    #[schema(example = "pkg:npm/rxjs@7.8.1")]
    purl: String,
    #[schema(example = "rxjs")]
    name: String,
    #[schema(example = "7.8.1")]
    version: String,
    /// Its SPDX expression; absent when nobody could determine it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "Apache-2.0")]
    licence: Option<String>,
    #[schema(example = "app/node_modules/rxjs/package.json")]
    path: String,
    /// The layer that wrote it, by digest.
    layer: String,
}

impl From<ArtefactComposition> for ArtefactCompositionView {
    fn from(composition: ArtefactComposition) -> Self {
        let components = composition.occurrences.into_iter().map(component).collect();
        match composition.quality {
            Err(uncomposed) => Self::of(unrecorded(uncomposed), None, Vec::new(), components),
            Ok(CompositionQuality::Complete) => Self::of("complete", None, Vec::new(), components),
            Ok(CompositionQuality::Partial { reasons }) => Self::of(
                "partial",
                None,
                reasons.into_iter().map(unread_record).collect(),
                components,
            ),
            Ok(CompositionQuality::Unknown { reason }) => {
                Self::of("unknown", Some(unknown(reason)), Vec::new(), components)
            }
        }
    }
}

impl ArtefactCompositionView {
    fn of(
        quality: &'static str,
        unknown: Option<UnknownCompositionView>,
        partial: Vec<UnreadRecordView>,
        components: Vec<ComponentView>,
    ) -> Self {
        Self {
            quality,
            unknown,
            partial,
            components,
        }
    }
}

fn unrecorded(uncomposed: Uncomposed) -> &'static str {
    match uncomposed {
        Uncomposed::Awaited => "pending",
        Uncomposed::GivenUp => "given-up",
        Uncomposed::Listing => "per-image",
        Uncomposed::Never => "not-read",
    }
}

fn component(occurrence: Occurrence) -> ComponentView {
    ComponentView {
        purl: occurrence.component.purl,
        name: occurrence.component.name,
        version: occurrence.component.version,
        licence: match occurrence.component.licence {
            Licence::Expression(expression) => Some(expression),
            Licence::Undetermined => None,
        },
        path: occurrence.path,
        layer: occurrence.layer,
    }
}

fn unread_record(reason: PartialReason) -> UnreadRecordView {
    UnreadRecordView {
        path: reason.path,
        detail: reason.detail,
    }
}

fn unknown(reason: UnknownReason) -> UnknownCompositionView {
    let (reason, explanation) = match reason {
        UnknownReason::NoPackageDatabase => (
            "no-package-database",
            "No package database was found in any layer.".to_owned(),
        ),
        UnknownReason::UnreadableDatabase { path, detail } => (
            "unreadable-database",
            format!("The package database at {path} could not be read: {detail}."),
        ),
        UnknownReason::UnsupportedDatabase { path } => (
            "unsupported-database",
            format!("The package database at {path} is of a kind Vauban does not read."),
        ),
        UnknownReason::LimitCrossed { layer, limit } => (
            "limit-crossed",
            format!("Reading layer {layer} crossed the {limit} limit."),
        ),
        UnknownReason::EscapesRoot { layer, path } => (
            "escapes-root",
            format!("Layer {layer} writes {path}, outside the image's root."),
        ),
        UnknownReason::UnreadableLayer { layer, detail } => (
            "unreadable-layer",
            format!("Layer {layer} could not be read: {detail}."),
        ),
        UnknownReason::UnreadableManifest { detail } => (
            "unreadable-manifest",
            format!("Its manifest could not be read: {detail}."),
        ),
    };
    UnknownCompositionView {
        reason,
        explanation,
    }
}

/// One answer for an artefact never held and one the caller may read nowhere.
fn unknown_artefact() -> Response {
    Problem::new(
        StatusCode::NOT_FOUND,
        "artefact-unknown",
        "No artefact you may read is known under this name.",
    )
    .into_response()
}

fn unavailable() -> Response {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "composition-unavailable",
        "The artefact's composition cannot be read for now.",
    )
    .into_response()
}

#[utoipa::path(
    get,
    path = PATH,
    operation_id = "read_artefact_composition",
    tag = "artefacts",
    params(("digest" = String, Path, description = "The artefact's digest, `sha256:` and all")),
    responses(
        (status = 200, description = "What the artefact is made of", body = ArtefactCompositionView),
        (status = 404, description = "No artefact the caller may read is known under this digest", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "The composition cannot be read for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn read<P, C, N, S>(
    State(api): Shared<P, C, N, S>,
    Path(digest): Path<String>,
    headers: HeaderMap,
) -> Response
where
    P: ArtefactPlacements,
    C: ArtefactCompositions,
    N: AwaitedCompositions,
    S: Sessions,
{
    let Ok(caller) = caller(&api.sessions, &headers).await else {
        return unavailable();
    };
    let Ok(digest) = digest.parse::<Digest>() else {
        return unknown_artefact();
    };
    match artefact_composition(
        &api.placements,
        &api.compositions,
        &api.awaited,
        &caller,
        &digest,
    )
    .await
    {
        Ok(Some(composition)) => Json(ArtefactCompositionView::from(composition)).into_response(),
        Ok(None) => unknown_artefact(),
        Err(error) => stopped(&error).unwrap_or_else(unavailable),
    }
}
