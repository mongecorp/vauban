//! Blob uploads, monolithic or chunked, cross-repository mounts, and blob existence.

use std::collections::HashMap;

use axum::body::{Body, HttpBody};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use tokio_util::io::ReaderStream;
use vauban_storage::contract::{
    BlobStore, BlobStoreError, BlobUploads, Digest, UploadError, UploadId,
};

use vauban_policy_contract::Enforcement;

use super::error::OciError;
use super::room::within;
use super::{Oci, Use, Who, content, manifests};
use crate::application::port::{
    AuditTrail, Manifests, ManifestsError, Repositories, RepositoryAccess,
};
use crate::domain::{Repository, RepositoryKind};

type Answer = Result<Response, OciError>;

pub(super) async fn start<
    R: Repositories,
    M: Manifests,
    S: BlobStore + BlobUploads,
    T,
    G: RepositoryAccess,
    E: Enforcement,
>(
    oci: &Oci<R, M, S, T, G, E>,
    who: &Who,
    name: &str,
    query: &HashMap<String, String>,
    body: Body,
) -> Answer {
    let repository = oci.writable(name, who).await?;
    if let Some(quota) = repository.rules().quota {
        let usage = oci
            .manifests
            .usage(repository.name())
            .await
            .map_err(|error| {
                tracing::error!(%error, "the manifests failed a request");
                OciError::Unavailable
            })?;
        if usage >= quota {
            return Err(OciError::QuotaExceeded);
        }
    }
    if let Some(mounted) = query.get("mount") {
        let digest = parse_digest(mounted)?;
        let is_held_where_it_lies = match query.get("from") {
            Some(from) => match oci.readable(from, who).await {
                Ok(source) => held(oci, who, &source, &digest).await.is_ok(),
                Err(_) => false,
            },
            None => false,
        };
        if is_held_where_it_lies && oci.store.exists(&digest).await.map_err(unavailable)? {
            hold(oci, &repository, &digest).await?;
            return Ok(created(name, &digest));
        }
    }
    let upload = oci.store.start().await.map_err(upload_error)?;
    oci.manifests
        .begin_upload(upload, repository.name(), who.principal())
        .await
        .map_err(manifests_unavailable)?;
    let Some(closing) = query.get("digest") else {
        return Ok(accepted(name, upload, 0));
    };
    let digest = parse_digest(closing)?;
    let room = room_for(oci, &repository, 0, declared_length(&body)).await?;
    let (content, crossing) = within(content(body), room);
    oci.store
        .append(upload, 0, content)
        .await
        .map_err(|error| past_the_quota(crossing.is_crossed(), error))?;
    finish(oci, &repository, upload, &digest).await
}

pub(super) async fn append<
    R: Repositories,
    M: Manifests,
    S: BlobStore + BlobUploads,
    T,
    G: RepositoryAccess,
    E: Enforcement,
>(
    oci: &Oci<R, M, S, T, G, E>,
    who: &Who,
    name: &str,
    upload: &str,
    headers: &HeaderMap,
    body: Body,
) -> Answer {
    let repository = oci.writable(name, who).await?;
    let upload = owned_upload(oci, who, &repository, upload).await?;
    let received = oci.store.received(upload).await.map_err(upload_error)?;
    let room = room_for(oci, &repository, received, declared_length(&body)).await?;
    let offset = match headers.get(header::CONTENT_RANGE) {
        Some(range) => range_start(range).ok_or(OciError::BlobUploadInvalid)?,
        None => received,
    };
    let (content, crossing) = within(content(body), room);
    match oci.store.append(upload, offset, content).await {
        Ok(received) => {
            oci.manifests
                .touch_upload(upload)
                .await
                .map_err(manifests_unavailable)?;
            Ok(accepted(name, upload, received))
        }
        Err(UploadError::OutOfOrder { expected }) => Ok(not_satisfiable(name, upload, expected)),
        Err(error) => Err(past_the_quota(crossing.is_crossed(), error)),
    }
}

pub(super) async fn close<
    R: Repositories,
    M: Manifests,
    S: BlobStore + BlobUploads,
    T,
    G: RepositoryAccess,
    E: Enforcement,
>(
    oci: &Oci<R, M, S, T, G, E>,
    who: &Who,
    name: &str,
    upload: &str,
    query: &HashMap<String, String>,
    body: Body,
) -> Answer {
    let repository = oci.writable(name, who).await?;
    let upload = owned_upload(oci, who, &repository, upload).await?;
    let digest = parse_digest(query.get("digest").ok_or(OciError::DigestInvalid)?)?;
    let received = oci.store.received(upload).await.map_err(upload_error)?;
    let room = room_for(oci, &repository, received, declared_length(&body)).await?;
    let (content, crossing) = within(content(body), room);
    oci.store
        .append(upload, received, content)
        .await
        .map_err(|error| past_the_quota(crossing.is_crossed(), error))?;
    finish(oci, &repository, upload, &digest).await
}

pub(super) async fn progress<
    R: Repositories,
    M: Manifests,
    S: BlobStore + BlobUploads,
    T,
    G: RepositoryAccess,
    E: Enforcement,
>(
    oci: &Oci<R, M, S, T, G, E>,
    who: &Who,
    name: &str,
    upload: &str,
) -> Answer {
    let repository = oci.writable(name, who).await?;
    let upload = owned_upload(oci, who, &repository, upload).await?;
    let received = oci.store.received(upload).await.map_err(upload_error)?;
    let mut response = accepted(name, upload, received);
    *response.status_mut() = StatusCode::NO_CONTENT;
    Ok(response)
}

pub(super) async fn cancel<
    R: Repositories,
    M: Manifests,
    S: BlobStore + BlobUploads,
    T,
    G: RepositoryAccess,
    E: Enforcement,
>(
    oci: &Oci<R, M, S, T, G, E>,
    who: &Who,
    name: &str,
    upload: &str,
) -> Answer {
    let repository = oci.writable(name, who).await?;
    let upload = owned_upload(oci, who, &repository, upload).await?;
    oci.store.cancel(upload).await.map_err(upload_error)?;
    oci.manifests
        .end_upload(upload)
        .await
        .map_err(manifests_unavailable)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

pub(super) async fn exists<
    R: Repositories,
    M: Manifests,
    S: BlobStore + BlobUploads,
    T: AuditTrail,
    G: RepositoryAccess,
    E: Enforcement,
>(
    oci: &Oci<R, M, S, T, G, E>,
    who: &Who,
    name: &str,
    digest: &str,
) -> Answer {
    let repository = oci.readable(name, who).await?;
    let digest = parse_digest(digest)?;
    held(oci, who, &repository, &digest).await?;
    let blob = oci.store.get(&digest).await.map_err(unavailable)?;
    let blob = blob.ok_or(OciError::BlobUnknown)?;
    Ok((
        [
            (header::CONTENT_LENGTH, blob.size.to_string()),
            (
                header::HeaderName::from_static("docker-content-digest"),
                digest.to_string(),
            ),
        ],
        Body::empty(),
    )
        .into_response())
}

pub(super) async fn fetch<
    R: Repositories,
    M: Manifests,
    S: BlobStore + BlobUploads,
    T: AuditTrail,
    G: RepositoryAccess,
    E: Enforcement,
>(
    oci: &Oci<R, M, S, T, G, E>,
    who: &Who,
    name: &str,
    digest: &str,
) -> Answer {
    let repository = oci.readable(name, who).await?;
    let digest = parse_digest(digest)?;
    let holder = held(oci, who, &repository, &digest).await?;
    judged_as_a_manifest(oci, who, &repository, &holder, &digest).await?;
    let blob = oci.store.get(&digest).await.map_err(unavailable)?;
    let blob = blob.ok_or(OciError::BlobUnknown)?;
    Ok((
        [
            (header::CONTENT_LENGTH, blob.size.to_string()),
            (header::CONTENT_TYPE, "application/octet-stream".to_owned()),
            (
                header::HeaderName::from_static("docker-content-digest"),
                digest.to_string(),
            ),
        ],
        Body::from_stream(ReaderStream::new(blob.content)),
    )
        .into_response())
}

/// How many more bytes the upload may receive: refused when what the repository holds, what the
/// upload received and the declared length would pass the quota, or with no declared length once
/// they reach it; unbounded without a quota.
async fn room_for<R, M: Manifests, S, T, G, E>(
    oci: &Oci<R, M, S, T, G, E>,
    repository: &Repository,
    received: u64,
    declared: Option<u64>,
) -> Result<u64, OciError> {
    let Some(quota) = repository.rules().quota else {
        return Ok(u64::MAX);
    };
    let usage = oci
        .manifests
        .usage(repository.name())
        .await
        .map_err(|error| {
            tracing::error!(%error, "the manifests failed a request");
            OciError::Unavailable
        })?;
    let held = usage.saturating_add(received);
    let room = quota.saturating_sub(held);
    let is_past_the_quota = held > quota
        || match declared {
            Some(declared) => declared > room,
            None => room == 0,
        };
    match is_past_the_quota {
        true => Err(OciError::QuotaExceeded),
        false => Ok(room),
    }
}

/// The quota answer for an append whose body tried to pass its room, else the upload's own.
fn past_the_quota(is_crossed: bool, error: UploadError) -> OciError {
    match is_crossed {
        true => OciError::QuotaExceeded,
        false => upload_error(error),
    }
}

/// The body's length when the request declares it.
fn declared_length(body: &Body) -> Option<u64> {
    HttpBody::size_hint(body).exact()
}

async fn finish<R: Repositories, M: Manifests, S: BlobStore + BlobUploads, T, G, E>(
    oci: &Oci<R, M, S, T, G, E>,
    repository: &Repository,
    upload: UploadId,
    digest: &Digest,
) -> Answer {
    oci.store
        .finish(upload, digest)
        .await
        .map_err(upload_error)?;
    oci.manifests
        .end_upload(upload)
        .await
        .map_err(manifests_unavailable)?;
    hold(oci, repository, digest).await?;
    Ok(created(&repository.name().to_string(), digest))
}

/// Finds `digest` held by `repository`, or by a member of it the caller may read; a blob held
/// only elsewhere is unknown here.
async fn held<R, M, S, T, G, E>(
    oci: &Oci<R, M, S, T, G, E>,
    who: &Who,
    repository: &Repository,
    digest: &Digest,
) -> Result<Repository, OciError>
where
    R: Repositories,
    M: Manifests,
    G: RepositoryAccess,
    E: Enforcement,
{
    if repository.kind() != RepositoryKind::Virtual {
        holds(oci, repository, digest).await?;
        return Ok(repository.clone());
    }
    for member in oci.resolution_order(repository).await?.repositories() {
        if oci.may(member, Use::Read, who).await.is_ok() && holds(oci, member, digest).await.is_ok()
        {
            return Ok(member.clone());
        }
    }
    Err(OciError::BlobUnknown)
}

/// Asks policy about a manifest read through the blob route, as a manifest pull would be asked,
/// for the repository requested and the one holding it.
async fn judged_as_a_manifest<R, M, S, T, G, E>(
    oci: &Oci<R, M, S, T, G, E>,
    who: &Who,
    requested: &Repository,
    holder: &Repository,
    digest: &Digest,
) -> Result<(), OciError>
where
    M: Manifests,
    S: BlobStore,
    T: AuditTrail,
    E: Enforcement,
{
    let is_a_manifest = oci
        .manifests
        .kept(holder.name(), digest)
        .await
        .map_err(manifests_unavailable)?
        .is_some();
    if !is_a_manifest {
        return Ok(());
    }
    manifests::judged_where_enforced(oci, who, requested, holder, digest).await
}

async fn holds<R, M: Manifests, S, T, G, E>(
    oci: &Oci<R, M, S, T, G, E>,
    repository: &Repository,
    digest: &Digest,
) -> Result<(), OciError> {
    let is_held = oci
        .manifests
        .holds(repository.name(), digest)
        .await
        .map_err(manifests_unavailable)?;
    if is_held {
        Ok(())
    } else {
        Err(OciError::BlobUnknown)
    }
}

async fn hold<R, M: Manifests, S, T, G, E>(
    oci: &Oci<R, M, S, T, G, E>,
    repository: &Repository,
    digest: &Digest,
) -> Result<(), OciError> {
    oci.manifests
        .hold(repository.name(), digest)
        .await
        .map_err(manifests_unavailable)
}

fn manifests_unavailable(error: ManifestsError) -> OciError {
    tracing::error!(%error, "the manifests failed a request");
    OciError::Unavailable
}

fn created(name: &str, digest: &Digest) -> Response {
    (
        StatusCode::CREATED,
        [
            (header::LOCATION, format!("/v2/{name}/blobs/{digest}")),
            (
                header::HeaderName::from_static("docker-content-digest"),
                digest.to_string(),
            ),
        ],
    )
        .into_response()
}

fn accepted(name: &str, upload: UploadId, received: u64) -> Response {
    (
        StatusCode::ACCEPTED,
        [
            (
                header::LOCATION,
                format!("/v2/{name}/blobs/uploads/{upload}"),
            ),
            (header::RANGE, range(received)),
            (
                header::HeaderName::from_static("docker-upload-uuid"),
                upload.to_string(),
            ),
        ],
    )
        .into_response()
}

fn not_satisfiable(name: &str, upload: UploadId, received: u64) -> Response {
    let mut response = accepted(name, upload, received);
    *response.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
    response
}

/// The inclusive byte range received, as the specification writes it.
fn range(received: u64) -> String {
    format!("0-{}", received.saturating_sub(1))
}

fn range_start(range: &header::HeaderValue) -> Option<u64> {
    let (start, _) = range.to_str().ok()?.split_once('-')?;
    start.parse().ok()
}

fn parse_digest(text: &str) -> Result<Digest, OciError> {
    text.parse().map_err(|_| OciError::DigestInvalid)
}

/// The upload `text` names, when `who` started it in `repository`; any other is unknown to them.
async fn owned_upload<R, M: Manifests, S, T, G, E>(
    oci: &Oci<R, M, S, T, G, E>,
    who: &Who,
    repository: &Repository,
    text: &str,
) -> Result<UploadId, OciError> {
    let upload = parse_upload(text)?;
    let is_owned = oci
        .manifests
        .is_upload_of(upload, repository.name(), who.principal())
        .await
        .map_err(manifests_unavailable)?;
    if !is_owned {
        return Err(OciError::BlobUploadUnknown);
    }
    Ok(upload)
}

fn parse_upload(text: &str) -> Result<UploadId, OciError> {
    text.parse().map_err(|_| OciError::BlobUploadUnknown)
}

fn upload_error(error: UploadError) -> OciError {
    match error {
        UploadError::UnknownUpload => OciError::BlobUploadUnknown,
        UploadError::OutOfOrder { .. } => OciError::BlobUploadInvalid,
        UploadError::Store(BlobStoreError::DigestMismatch(_)) => OciError::DigestInvalid,
        UploadError::Store(BlobStoreError::UnreadableContent(_)) => OciError::BlobUploadInvalid,
        UploadError::Store(error) => unavailable(error),
    }
}

fn unavailable(error: BlobStoreError) -> OciError {
    tracing::error!(%error, "the blob store failed a request");
    OciError::Unavailable
}
