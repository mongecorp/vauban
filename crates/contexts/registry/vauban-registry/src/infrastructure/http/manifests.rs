//! Manifest uploads by tag or digest: accepted only once every blob they reference is held.

use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use sha2::{Digest as _, Sha256};
use vauban_storage::contract::{Blob, BlobStore, BlobStoreError, BlobUploads, Digest};

use super::Oci;
use super::error::OciError;
use crate::application::port::{Manifests, ManifestsError, Repositories};
use crate::domain::{PushedManifest, Referrer, RepositoryName, TagName};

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
    let blobs = digests_of(&document, &["layers"], true)?;
    let children = digests_of(&document, &["manifests"], false)?;
    for blob in &blobs {
        if !oci.store.exists(blob).await.map_err(unavailable)? {
            return Err(OciError::ManifestBlobUnknown);
        }
    }
    for manifest in &children {
        let pushed_here = oci
            .manifests
            .media_type(&repository, manifest)
            .await
            .map_err(|error| {
                tracing::error!(%error, "the manifests failed a request");
                OciError::Unavailable
            })?;
        if pushed_here.is_none() {
            return Err(OciError::ManifestBlobUnknown);
        }
    }
    oci.store
        .put(&digest, bytes.as_ref())
        .await
        .map_err(unavailable)?;
    let subject = subject_of(&document, &digest, &media_type, bytes.len())?;
    let pushed = PushedManifest {
        repository,
        digest: digest.clone(),
        media_type,
        tag,
        subject,
        references: blobs.into_iter().chain(children).collect(),
    };
    oci.manifests
        .record(&pushed)
        .await
        .map_err(|error| match error {
            ManifestsError::BlobNotHeld(_) => OciError::ManifestBlobUnknown,
            ManifestsError::Unavailable(_) => {
                tracing::error!(%error, "the manifests failed a request");
                OciError::Unavailable
            }
        })?;
    let mut response = (
        StatusCode::CREATED,
        [
            (header::LOCATION, format!("/v2/{name}/manifests/{digest}")),
            (
                header::HeaderName::from_static("docker-content-digest"),
                digest.to_string(),
            ),
        ],
    )
        .into_response();
    if let Some((subject, _)) = &pushed.subject {
        let value = header::HeaderValue::from_str(&subject.to_string())
            .expect("a digest is a valid header value");
        response.headers_mut().insert("oci-subject", value);
    }
    Ok(response)
}

/// The subject a manifest names, and how it is listed among that subject's referrers.
fn subject_of(
    document: &serde_json::Value,
    digest: &Digest,
    media_type: &str,
    size: usize,
) -> Result<Option<(Digest, Referrer)>, OciError> {
    let Some(subject) = document["subject"]["digest"].as_str() else {
        return Ok(None);
    };
    let subject = subject.parse().map_err(|_| OciError::ManifestInvalid)?;
    let artifact_type = document["artifactType"]
        .as_str()
        .or_else(|| document["config"]["mediaType"].as_str())
        .map(str::to_owned);
    let annotations = serde_json::from_value(document["annotations"].clone()).unwrap_or_default();
    let referrer = Referrer {
        digest: digest.clone(),
        media_type: media_type.to_owned(),
        size: size as u64,
        artifact_type,
        annotations,
    };
    Ok(Some((subject, referrer)))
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
    let (digest, media_type, blob) = locate(oci, name, reference).await?;
    let mut bytes = Vec::new();
    let mut content = blob.content;
    tokio::io::AsyncReadExt::read_to_end(&mut content, &mut bytes)
        .await
        .map_err(|error| unavailable(BlobStoreError::UnreadableContent(error)))?;
    Ok((described(&digest, media_type, blob.size), bytes).into_response())
}

/// Deletes a manifest by digest; a tag is not deleted through this URL.
pub(super) async fn delete<R, M, S>(
    oci: &Oci<R, M, S>,
    name: &str,
    reference: &str,
) -> Result<Response, OciError>
where
    R: Repositories,
    M: Manifests,
{
    let repository = oci.declared(name).await?;
    let digest: Digest = reference.parse().map_err(|_| OciError::Unsupported)?;
    let deleted = oci
        .manifests
        .delete(&repository, &digest)
        .await
        .map_err(|error| {
            tracing::error!(%error, "the manifests failed a request");
            OciError::Unavailable
        })?;
    match deleted {
        true => Ok(StatusCode::ACCEPTED.into_response()),
        false => Err(OciError::ManifestUnknown),
    }
}

/// What a manifest read would answer, without its bytes.
pub(super) async fn head<R, M, S>(
    oci: &Oci<R, M, S>,
    name: &str,
    reference: &str,
) -> Result<Response, OciError>
where
    R: Repositories,
    M: Manifests,
    S: BlobStore + BlobUploads,
{
    let (digest, media_type, blob) = locate(oci, name, reference).await?;
    Ok((described(&digest, media_type, blob.size), Body::empty()).into_response())
}

async fn locate<R, M, S>(
    oci: &Oci<R, M, S>,
    name: &str,
    reference: &str,
) -> Result<(Digest, String, Blob), OciError>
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
    let blob = blob.ok_or(OciError::ManifestUnknown)?;
    Ok((digest, media_type, blob))
}

fn described(digest: &Digest, media_type: String, size: u64) -> [(header::HeaderName, String); 3] {
    [
        (header::CONTENT_TYPE, media_type),
        (header::CONTENT_LENGTH, size.to_string()),
        (
            header::HeaderName::from_static("docker-content-digest"),
            digest.to_string(),
        ),
    ]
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

/// The digests listed under `fields`, and the config's when `with_config`.
fn digests_of(
    document: &serde_json::Value,
    fields: &[&str],
    with_config: bool,
) -> Result<Vec<Digest>, OciError> {
    let config = with_config
        .then(|| document["config"]["digest"].as_str())
        .flatten();
    let listed = fields
        .iter()
        .filter_map(|field| document[*field].as_array())
        .flatten()
        .filter_map(|descriptor| descriptor["digest"].as_str());
    config
        .into_iter()
        .chain(listed)
        .map(|digest| digest.parse().map_err(|_| OciError::ManifestInvalid))
        .collect()
}

fn unavailable(error: BlobStoreError) -> OciError {
    tracing::error!(%error, "the blob store failed a request");
    OciError::Unavailable
}
