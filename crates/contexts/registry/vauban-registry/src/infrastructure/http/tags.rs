//! The tag list, in lexical order, paginated by `n` and `last`.

use std::collections::HashMap;

use axum::Json;
use axum::http::header;
use axum::response::{IntoResponse, Response};

use vauban_policy_contract::Enforcement;

use super::error::OciError;
use super::{Oci, Who};
use crate::application::port::{Manifests, Repositories, RepositoryAccess};
use crate::domain::TagName;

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
    query: &HashMap<String, String>,
) -> Result<Response, OciError> {
    let repository = oci.readable(name, who).await?;
    let repository = repository.name();
    let limit: Option<u32> = query
        .get("n")
        .map(|n| n.parse().map_err(|_| OciError::Unsupported))
        .transpose()?;
    let after: Option<TagName> = query
        .get("last")
        .map(|last| last.parse().map_err(|_| OciError::Unsupported))
        .transpose()?;
    let mut tags = oci
        .manifests
        .tags(repository, after.as_ref(), limit.map(|n| n + 1))
        .await
        .map_err(|error| {
            tracing::error!(%error, "the manifests failed a request");
            OciError::Unavailable
        })?;
    let next = match limit {
        Some(n) if tags.len() > n as usize => {
            tags.truncate(n as usize);
            tags.last()
                .map(|last| format!("</v2/{name}/tags/list?n={n}&last={last}>; rel=\"next\""))
        }
        _ => None,
    };
    let tags: Vec<String> = tags.iter().map(TagName::to_string).collect();
    let body = Json(serde_json::json!({ "name": name, "tags": tags }));
    Ok(match next {
        Some(link) => ([(header::LINK, link)], body).into_response(),
        None => body.into_response(),
    })
}
