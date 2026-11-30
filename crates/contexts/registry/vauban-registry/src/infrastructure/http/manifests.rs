//! Manifest uploads by tag or digest: accepted only once every blob they reference is held.

use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use sha2::{Digest as _, Sha256};
use vauban_storage::contract::{BlobStore, BlobUploads, Digest};

use super::Oci;
use super::error::OciError;
use crate::application::port::{Manifests, Repositories};
use crate::domain::{PushedManifest, RepositoryName, TagName};

/// The size registries commonly accept for one manifest.
const LARGEST_MANIFEST: usize = 4 * 1024 * 1024;

pub(super) async fn put<R, M, S>(
    oci: &Oci<R, M, S>,
    name: &str,
    reference: &str,
    headers: &HeaderMap,
    body: Body,
) -> Result<Response, OciError>
where
    R: Repositories,
    M: Manifests,
    S: BlobStore + BlobUploads,
{
    let repository = oci.declared(name).await?;
    let bytes = to_bytes(body, LARGEST_MANIFEST)
        .await
        .map_err(|_| OciError::ManifestInvalid)?;
    let digest = digest_of(&bytes);
    let tag = tag_of(reference, &digest)?;
    let document: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| OciError::ManifestInvalid)?;
    let media_type = media_type_of(headers, &document)?;
    for referenced in references(&document) {
        let referenced: Digest = referenced.parse().map_err(|_| OciError::ManifestInvalid)?;
        if !oci.store.exists(&referenced).await.map_err(unavailable)? {
            return Err(OciError::ManifestBlobUnknown);
        }
    }
    oci.store
        .put(&digest, bytes.as_ref())
        .await
        .map_err(unavailable)?;
    let pushed = PushedManifest {
        repository,
        digest: digest.clone(),
        media_type,
        tag,
    };
    oci.manifests.record(&pushed).await.map_err(|error| {
        tracing::error!(%error, "the manifests failed a request");
        OciError::Unavailable
    })?;
    Ok((
        StatusCode::CREATED,
        [
            (header::LOCATION, format!("/v2/{name}/manifests/{digest}")),
            (
                header::HeaderName::from_static("docker-content-digest"),
                digest.to_string(),
            ),
        ],
    )
        .into_response())
}

/// A manifest read back by tag or digest.
pub(super) async fn get<R, M, S>(
    oci: &Oci<R, M, S>,
    name: &str,
    reference: &str,
) -> Result<Response, OciError>
where
    R: Repositories,
    M: Manifests,
    S: BlobStore + BlobUploads,
{
    let repository = oci.declared(name).await?;
    let digest = resolve(oci, &repository, reference).await?;
    let media_type = oci
        .manifests
        .media_type(&repository, &digest)
        .await
        .map_err(|error| {
            tracing::error!(%error, "the manifests failed a request");
            OciError::Unavailable
        })?
        .ok_or(OciError::ManifestUnknown)?;
    let blob = oci.store.get(&digest).await.map_err(unavailable)?;
    let mut bytes = Vec::new();
    let mut content = blob.ok_or(OciError::ManifestUnknown)?.content;
    tokio::io::AsyncReadExt::read_to_end(&mut content, &mut bytes)
        .await
        .map_err(|error| {
            unavailable(vauban_storage::contract::BlobStoreError::UnreadableContent(
                error,
            ))
        })?;
    Ok((
        [
            (header::CONTENT_TYPE, media_type),
            (
                header::HeaderName::from_static("docker-content-digest"),
                digest.to_string(),
            ),
        ],
        bytes,
    )
        .into_response())
}

async fn resolve<R, M: Manifests, S>(
    oci: &Oci<R, M, S>,
    repository: &RepositoryName,
    reference: &str,
) -> Result<Digest, OciError> {
    if let Ok(digest) = reference.parse() {
        return Ok(digest);
    }
    let tag: TagName = reference.parse().map_err(|_| OciError::ManifestUnknown)?;
    let tagged = oci
        .manifests
        .tagged(repository, &tag)
        .await
        .map_err(|error| {
            tracing::error!(%error, "the manifests failed a request");
            OciError::Unavailable
        })?;
    tagged.ok_or(OciError::ManifestUnknown)
}

fn digest_of(bytes: &[u8]) -> Digest {
    let hex: String = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
        .parse()
        .expect("a SHA-256 digest is well formed")
}

/// The tag a reference names, or none when it names the manifest's own digest.
fn tag_of(reference: &str, digest: &Digest) -> Result<Option<TagName>, OciError> {
    if let Ok(named) = reference.parse::<Digest>() {
        return match &named == digest {
            true => Ok(None),
            false => Err(OciError::DigestInvalid),
        };
    }
    reference
        .parse()
        .map(Some)
        .map_err(|_| OciError::ManifestInvalid)
}

fn media_type_of(headers: &HeaderMap, document: &serde_json::Value) -> Result<String, OciError> {
    let declared = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    declared
        .or_else(|| document["mediaType"].as_str())
        .map(str::to_owned)
        .ok_or(OciError::ManifestInvalid)
}

/// The digests a manifest or an index points at.
fn references(document: &serde_json::Value) -> Vec<&str> {
    let config = document["config"]["digest"].as_str();
    let listed = ["layers", "manifests"]
        .into_iter()
        .filter_map(|field| document[field].as_array())
        .flatten()
        .filter_map(|descriptor| descriptor["digest"].as_str());
    config.into_iter().chain(listed).collect()
}

fn unavailable(error: vauban_storage::contract::BlobStoreError) -> OciError {
    tracing::error!(%error, "the blob store failed a request");
    OciError::Unavailable
}
