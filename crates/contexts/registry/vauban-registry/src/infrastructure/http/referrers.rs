//! The referrers of a subject digest, as an image index, optionally filtered by artifact type.

use std::collections::HashMap;

use axum::Json;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use vauban_storage::contract::Digest;

use vauban_policy_contract::Enforcement;

use super::error::OciError;
use super::{Oci, Who};
use crate::application::port::{Manifests, Repositories, RepositoryAccess};
use crate::domain::Referrer;

const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";

pub(super) async fn list<
    R: Repositories,
    M: Manifests,
    S,
    T,
    G: RepositoryAccess,
    E: Enforcement,
>(
    oci: &Oci<R, M, S, T, G, E>,
    who: &Who,
    name: &str,
    subject: &str,
    query: &HashMap<String, String>,
) -> Result<Response, OciError> {
    let repository = oci.readable(name, who).await?;
    let repository = repository.name();
    let subject: Digest = subject.parse().map_err(|_| OciError::DigestInvalid)?;
    let artifact_type = query.get("artifactType").map(String::as_str);
    let referrers = oci
        .manifests
        .referrers(repository, &subject, artifact_type)
        .await
        .map_err(|error| {
            tracing::error!(%error, "the manifests failed a request");
            OciError::Unavailable
        })?;
    let index = Json(serde_json::json!({
        "schemaVersion": 2,
        "mediaType": OCI_INDEX,
        "manifests": referrers.iter().map(descriptor).collect::<Vec<_>>(),
    }));
    let mut response = ([(header::CONTENT_TYPE, OCI_INDEX)], index).into_response();
    if artifact_type.is_some() {
        response.headers_mut().insert(
            "oci-filters-applied",
            header::HeaderValue::from_static("artifactType"),
        );
    }
    Ok(response)
}

fn descriptor(referrer: &Referrer) -> serde_json::Value {
    let mut descriptor = serde_json::json!({
        "mediaType": referrer.media_type,
        "digest": referrer.digest.to_string(),
        "size": referrer.size,
    });
    if let Some(artifact_type) = &referrer.artifact_type {
        descriptor["artifactType"] = artifact_type.clone().into();
    }
    if !referrer.annotations.is_empty() {
        descriptor["annotations"] = serde_json::json!(referrer.annotations);
    }
    descriptor
}
