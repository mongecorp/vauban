//! `/api/artefacts/{digest}/images`: the images a multi-arch image lists.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use utoipa::ToSchema;
use vauban_identity_contract::Sessions;
use vauban_storage::contract::Digest;

use super::artefacts::{ARTEFACTS, unknown};
use super::listed_image::ListedImageView;
use super::repositories::{Affordance, Problem, caller, unavailable};
use crate::application::port::{
    JsonDocuments, ManifestHolders, Placements, Repositories, RepositoryReading,
};
use crate::application::{IndexedImage, IndexedImages, Lacking, Listing};
use crate::domain::Upstream;

pub const IMAGES: &str = "/api/artefacts/{digest}/images";

/// What the route answers from.
pub struct IndexedImagesApi<P, R, A, H, D, S> {
    images: IndexedImages<P, R, A, H, D>,
    sessions: S,
}

impl<P, R, A, H, D, S> IndexedImagesApi<P, R, A, H, D, S> {
    pub fn new(images: IndexedImages<P, R, A, H, D>, sessions: S) -> Self {
        Self { images, sessions }
    }
}

type Shared<P, R, A, H, D, S> = Arc<IndexedImagesApi<P, R, A, H, D, S>>;

/// The images a multi-arch image lists, in its order, its attestations left out: the first 1,000
/// when it lists more.
#[derive(Debug, Serialize, ToSchema)]
pub struct IndexedImagesView {
    /// How many it lists, shown here or not.
    count: usize,
    images: Vec<IndexedImageView>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IndexedImageView {
    #[serde(flatten)]
    image: ListedImageView,
    /// The repositories the caller may read that hold it, by name.
    held_in: Vec<String>,
    /// Those that hold the multi-arch image without it.
    not_held_in: Vec<LackingView>,
    links: IndexedImageLinks,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LackingView {
    #[schema(example = "dockerhub/library/nginx")]
    repository: String,
    /// The repository downloads it from its upstream once it is pulled.
    is_downloaded_when_pulled: bool,
    /// The upstream it would download it from; absent where it downloads nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "https://registry-1.docker.io/library/nginx")]
    upstream: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct IndexedImageLinks {
    /// The image itself; absent while no repository the caller may read holds it.
    #[serde(rename = "self", skip_serializing_if = "Option::is_none")]
    own: Option<Affordance>,
}

impl From<IndexedImage> for IndexedImageView {
    fn from(image: IndexedImage) -> Self {
        let own = (!image.held_in.is_empty()).then(|| Affordance {
            method: "GET",
            href: format!("{ARTEFACTS}/{}", image.listed.digest),
        });
        Self {
            image: image.listed.into(),
            held_in: image.held_in,
            not_held_in: image.not_held_in.into_iter().map(Into::into).collect(),
            links: IndexedImageLinks { own },
        }
    }
}

impl From<Lacking> for LackingView {
    fn from(lacking: Lacking) -> Self {
        Self {
            repository: lacking.repository,
            is_downloaded_when_pulled: lacking.downloads_from.is_some(),
            upstream: lacking.downloads_from.as_ref().map(Upstream::shown),
        }
    }
}

#[utoipa::path(
    get,
    path = "/api/artefacts/{digest}/images",
    operation_id = "read_indexed_images",
    tag = "artefacts",
    params(("digest" = String, Path, description = "The multi-arch image's digest, `sha256:` and all")),
    responses(
        (status = 200, description = "The images it lists, and where each is held", body = IndexedImagesView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No multi-arch image the caller may read is known under this digest", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "The images cannot be read for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn read<P, R, A, H, D, S>(
    State(api): State<Shared<P, R, A, H, D, S>>,
    Path(digest): Path<String>,
    headers: HeaderMap,
) -> Response
where
    P: Placements,
    R: Repositories,
    A: RepositoryReading,
    H: ManifestHolders,
    D: JsonDocuments,
    S: Sessions,
{
    let caller = match caller(&api.sessions, &headers).await {
        Ok(caller) => caller,
        Err(refusal) => return refusal.into_response(),
    };
    let Ok(digest) = digest.parse::<Digest>() else {
        return unknown();
    };
    match api.images.of(&caller, &digest).await {
        Ok(Some(Listing { images, count })) => {
            let images = images.into_iter().map(Into::into).collect();
            (StatusCode::OK, Json(IndexedImagesView { count, images })).into_response()
        }
        Ok(None) => unknown(),
        Err(error) => {
            tracing::error!(%error, "the images of an artefact could not be read");
            unavailable()
        }
    }
}

pub fn indexed_images_router<P, R, A, H, D, S>(api: IndexedImagesApi<P, R, A, H, D, S>) -> Router
where
    P: Placements + 'static,
    R: Repositories + 'static,
    A: RepositoryReading + 'static,
    H: ManifestHolders + 'static,
    D: JsonDocuments + 'static,
    S: Sessions + 'static,
{
    Router::new()
        .route(IMAGES, get(read::<P, R, A, H, D, S>))
        .with_state(Arc::new(api))
}
