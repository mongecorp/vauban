//! Manifest uploads by tag or digest: accepted only once every blob they reference is held.

use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use sha2::{Digest as _, Sha256};
use vauban_identity_contract::PrincipalId;
use vauban_storage::contract::{Blob, BlobStore, BlobStoreError, BlobUploads, Digest};

use time::OffsetDateTime;
use vauban_policy_contract::{Enforcement, PullDecision, PulledArtefact};

use super::error::OciError;
use super::{Oci, Use, Who, in_service};
use crate::application::port::{
    AuditTrail, Manifests, ManifestsError, Repositories, RepositoryAccess,
};
use crate::application::want_attachments;
use crate::contract::{ImageManifest, OCI_INDEX_TYPES, OCI_MANIFEST_TYPES};
use crate::domain::{
    LARGEST_MANIFEST, PushedManifest, Referrer, Repository, RepositoryKind, RepositoryName, TagName,
};

pub(super) async fn put<R, M, S, T, G, E>(
    oci: &Oci<R, M, S, T, G, E>,
    who: &Who,
    name: &str,
    reference: &str,
    headers: &HeaderMap,
    body: Body,
) -> Result<Response, OciError>
where
    R: Repositories,
    M: Manifests,
    S: BlobStore + BlobUploads + 'static,
    T: AuditTrail,
    G: RepositoryAccess,
    E: Enforcement,
{
    let repository = oci.writable(name, who).await?;
    let bytes = to_bytes(body, LARGEST_MANIFEST)
        .await
        .map_err(|_| OciError::ManifestInvalid)?;
    let declared_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    let pushed = store(
        &oci.manifests,
        oci.store.as_ref(),
        repository.name(),
        reference,
        &bytes,
        declared_type,
        Arrival::Pushed(who.principal()),
    );
    let pushed = match pushed.await {
        Err(OciError::TagImmutable) => {
            oci.trail
                .tag_move_refused(&who.caller(), &repository, &digest_of(&bytes), reference)
                .await;
            return Err(OciError::TagImmutable);
        }
        pushed => pushed?,
    };
    let digest = &pushed.digest;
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
pub(super) async fn get<R, M, S, T, G, E>(
    oci: &Oci<R, M, S, T, G, E>,
    who: &Who,
    name: &str,
    reference: &str,
) -> Result<Response, OciError>
where
    R: Repositories,
    M: Manifests,
    S: BlobStore + BlobUploads + 'static,
    T: AuditTrail,
    G: RepositoryAccess,
    E: Enforcement,
{
    let repository = oci.readable(name, who).await?;
    let (digest, media_type, blob, holder) =
        locate_as_upstream(oci, who, &repository, reference).await?;
    judged_where_enforced(oci, who, &repository, &holder, &digest).await?;
    oci.pulled.record(holder.name().clone(), digest.clone());
    let mut bytes = Vec::new();
    let mut content = blob.content;
    tokio::io::AsyncReadExt::read_to_end(&mut content, &mut bytes)
        .await
        .map_err(|error| unavailable(BlobStoreError::UnreadableContent(error)))?;
    Ok((described(&digest, media_type, blob.size), bytes).into_response())
}

/// Deletes a manifest by digest; a tag is not deleted through this URL.
pub(super) async fn delete<R, M, S, T, G, E>(
    oci: &Oci<R, M, S, T, G, E>,
    who: &Who,
    name: &str,
    reference: &str,
) -> Result<Response, OciError>
where
    R: Repositories,
    M: Manifests,
    T: AuditTrail,
    G: RepositoryAccess,
    E: Enforcement,
{
    let repository = oci.declared(name).await?;
    oci.may(&repository, Use::Write, who).await?;
    in_service(&repository)?;
    let digest: Digest = reference.parse().map_err(|_| OciError::Unsupported)?;
    let deleted = oci
        .manifests
        .delete(repository.name(), &digest)
        .await
        .map_err(|error| {
            tracing::error!(%error, "the manifests failed a request");
            OciError::Unavailable
        })?;
    if !deleted {
        return Err(OciError::ManifestUnknown);
    }
    oci.trail
        .manifest_deleted(&who.caller(), &repository, &digest)
        .await;
    Ok(StatusCode::ACCEPTED.into_response())
}

/// What a manifest read would answer, without its bytes.
pub(super) async fn head<R, M, S, T, G, E>(
    oci: &Oci<R, M, S, T, G, E>,
    who: &Who,
    name: &str,
    reference: &str,
) -> Result<Response, OciError>
where
    R: Repositories,
    M: Manifests,
    S: BlobStore + BlobUploads + 'static,
    T: AuditTrail,
    G: RepositoryAccess,
    E: Enforcement,
{
    let repository = oci.readable(name, who).await?;
    let (digest, media_type, blob, _) =
        locate_as_upstream(oci, who, &repository, reference).await?;
    Ok((described(&digest, media_type, blob.size), Body::empty()).into_response())
}

/// The manifest `digest` as `holder` keeps it, each part read only if policy asks.
struct KeptManifest<'a, M, S> {
    manifests: &'a M,
    store: &'a S,
    holder: &'a RepositoryName,
    digest: &'a Digest,
}

impl<M: Manifests, S: BlobStore> PulledArtefact for KeptManifest<'_, M, S> {
    async fn pushed_at(&self) -> Option<OffsetDateTime> {
        match self.manifests.kept(self.holder, self.digest).await {
            Ok(kept) => kept.map(|kept| kept.aged_from),
            Err(error) => {
                tracing::error!(%error, "the manifests failed a request");
                None
            }
        }
    }

    async fn is_an_index(&self) -> bool {
        match whole(self.store, self.digest).await {
            Ok(document) => is_an_index(&document),
            Err(error) => {
                tracing::error!(%error, digest = %self.digest, "a manifest pulled cannot be read");
                false
            }
        }
    }
}

/// The bytes kept under `digest`; none where the store no longer has them.
async fn whole(store: &impl BlobStore, digest: &Digest) -> Result<Vec<u8>, BlobStoreError> {
    let mut bytes = Vec::new();
    let Some(blob) = store.get(digest).await? else {
        return Ok(bytes);
    };
    let mut content = blob.content;
    tokio::io::AsyncReadExt::read_to_end(&mut content, &mut bytes)
        .await
        .map_err(BlobStoreError::UnreadableContent)?;
    Ok(bytes)
}

/// All an index may say: a document that says more may hold content of its own.
const SAID_OF_AN_INDEX: [&str; 6] = [
    "schemaVersion",
    "mediaType",
    "artifactType",
    "manifests",
    "subject",
    "annotations",
];

/// Whether `document` only lists manifests, whatever media type it was pushed as.
fn is_an_index(document: &[u8]) -> bool {
    let Ok(serde_json::Value::Object(said)) = serde_json::from_slice(document) else {
        return false;
    };
    said.get("manifests")
        .is_some_and(serde_json::Value::is_array)
        && said
            .keys()
            .all(|member| SAID_OF_AN_INDEX.contains(&member.as_str()))
}

/// A manifest found: its digest, media type and bytes, and the repository that holds it.
type Located = (Digest, String, Blob, Repository);

/// The same as [`locate`], a remote's tag first brought where its upstream has it if that is due.
async fn locate_as_upstream<R, M, S, T, G, E>(
    oci: &Oci<R, M, S, T, G, E>,
    who: &Who,
    repository: &Repository,
    reference: &str,
) -> Result<Located, OciError>
where
    R: Repositories,
    M: Manifests,
    S: BlobStore + BlobUploads + 'static,
    T: AuditTrail,
    G: RepositoryAccess,
    E: Enforcement,
{
    let located = locate(oci, who, repository, reference).await?;
    let (Some(tags), Ok(tag)) = (&oci.followed_tags, reference.parse::<TagName>()) else {
        return Ok(located);
    };
    let (.., holder) = &located;
    if tags.follow(holder, &tag).await {
        return locate(oci, who, repository, reference).await;
    }
    Ok(located)
}

async fn locate<R, M, S, T, G, E>(
    oci: &Oci<R, M, S, T, G, E>,
    who: &Who,
    repository: &Repository,
    reference: &str,
) -> Result<Located, OciError>
where
    R: Repositories,
    M: Manifests,
    S: BlobStore + BlobUploads + 'static,
    T: AuditTrail,
    G: RepositoryAccess,
    E: Enforcement,
{
    if repository.kind() == RepositoryKind::Virtual {
        return locate_through(oci, who, repository, reference).await;
    }
    locate_in(oci, repository, reference).await
}

/// Asks policy whether a manifest may be served, for the repository requested and the one holding
/// it, each that enforces policy.
pub(super) async fn judged_where_enforced<
    R,
    M: Manifests,
    S: BlobStore,
    T: AuditTrail,
    G,
    E: Enforcement,
>(
    oci: &Oci<R, M, S, T, G, E>,
    who: &Who,
    requested: &Repository,
    holder: &Repository,
    digest: &Digest,
) -> Result<(), OciError> {
    if requested.is_enforcement_enabled() {
        judged(oci, who, requested, holder.name(), digest).await?;
    }
    if holder.name() != requested.name() && holder.is_enforcement_enabled() {
        judged(oci, who, holder, holder.name(), digest).await?;
    }
    Ok(())
}

/// Asks policy whether a manifest read from a repository that enforces it may be served, as
/// pushed into `holder`. A HEAD is never asked: its answer carries no body, so a refusal there
/// would reach the client without its reason.
async fn judged<R, M: Manifests, S: BlobStore, T: AuditTrail, G, E: Enforcement>(
    oci: &Oci<R, M, S, T, G, E>,
    who: &Who,
    repository: &Repository,
    holder: &RepositoryName,
    digest: &Digest,
) -> Result<(), OciError> {
    let pulled = KeptManifest {
        manifests: &oci.manifests,
        store: oci.store.as_ref(),
        holder,
        digest,
    };
    let decision = oci
        .enforcement
        .on_pull(
            &repository.name().to_string(),
            repository.authority().as_uuid(),
            digest,
            &pulled,
        )
        .await;
    match decision {
        PullDecision::Serve => Ok(()),
        PullDecision::Refuse(refusal) => {
            want_attachments(&oci.manifests, holder, digest, &refusal).await;
            oci.trail
                .pull_refused(&who.caller(), repository, digest, &refusal.reference)
                .await;
            Err(OciError::RefusedByPolicy {
                address: oci.denial_address(refusal.reference.as_str()),
                refusal: Box::new(refusal),
            })
        }
        PullDecision::ServeUnevaluated => {
            tracing::warn!(repository = %repository.name(), %digest, "pull served unevaluated");
            Ok(())
        }
        PullDecision::RefuseUnjudged => Err(OciError::BeingEvaluated),
        PullDecision::RefuseCompositionNotRecorded => Err(OciError::CompositionNotRecorded),
        PullDecision::RefuseGivenUp(step) => {
            tracing::warn!(repository = %repository.name(), %digest, ?step, "pull refused as evaluating the artefact was given up on");
            Err(OciError::CouldNotBeEvaluated(step))
        }
        PullDecision::RefuseUnavailable => Err(OciError::PolicyUnavailable),
    }
}

/// The first member the reader may read, locals before remotes, that holds what `reference`
/// names.
async fn locate_through<R, M, S, T, G, E>(
    oci: &Oci<R, M, S, T, G, E>,
    who: &Who,
    group: &Repository,
    reference: &str,
) -> Result<Located, OciError>
where
    R: Repositories,
    M: Manifests,
    S: BlobStore + BlobUploads + 'static,
    T: AuditTrail,
    G: RepositoryAccess,
    E: Enforcement,
{
    let order = oci.resolution_order(group).await?;
    for member in order.repositories() {
        if oci.may(member, Use::Read, who).await.is_err() {
            continue;
        }
        let located = match locate_in(oci, member, reference).await {
            Err(OciError::ManifestUnknown) => continue,
            located => located?,
        };
        oci.manifests
            .record_resolution(group.name(), &located.0, member.name())
            .await
            .map_err(|error| {
                tracing::error!(%error, "the manifests failed a request");
                OciError::Unavailable
            })?;
        return Ok(located);
    }
    Err(OciError::ManifestUnknown)
}

async fn locate_in<R, M, S, T, G, E>(
    oci: &Oci<R, M, S, T, G, E>,
    repository: &Repository,
    reference: &str,
) -> Result<Located, OciError>
where
    R: Repositories,
    M: Manifests,
    S: BlobStore + BlobUploads + 'static,
    T: AuditTrail,
    G: RepositoryAccess,
    E: Enforcement,
{
    let held = recorded(oci, repository.name(), reference).await?;
    let (digest, media_type) = match (held, repository.fetches_from()) {
        (Some(held), _) => held,
        (None, Some(upstream)) => {
            if let Err(error) = oci.remote.pull(repository, upstream, reference).await {
                return Err(not_held_yet(oci, repository.name(), reference, error).await?);
            }
            recorded(oci, repository.name(), reference)
                .await?
                .ok_or(OciError::ManifestUnknown)?
        }
        (None, None) => return Err(OciError::ManifestUnknown),
    };
    let blob = oci.store.get(&digest).await.map_err(unavailable)?;
    let blob = blob.ok_or(OciError::ManifestUnknown)?;
    Ok((digest, media_type, blob, repository.clone()))
}

/// `error`, told as an image not held yet when an index the repository keeps lists it.
async fn not_held_yet<R, M: Manifests, S, T, G, E>(
    oci: &Oci<R, M, S, T, G, E>,
    repository: &RepositoryName,
    reference: &str,
    error: OciError,
) -> Result<OciError, OciError> {
    let (OciError::UpstreamUnreachable, Ok(digest)) = (&error, reference.parse()) else {
        return Ok(error);
    };
    let is_listed = oci.manifests.lists(repository, &digest).await;
    match is_listed.map_err(|error| {
        tracing::error!(%error, "the manifests failed a request");
        OciError::Unavailable
    })? {
        true => Ok(OciError::ListedNotHeldYet),
        false => Ok(error),
    }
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

/// The digest and media type of the manifest `reference` names in `repository`, if it was recorded there.
async fn recorded<R, M: Manifests, S, T, G, E>(
    oci: &Oci<R, M, S, T, G, E>,
    repository: &RepositoryName,
    reference: &str,
) -> Result<Option<(Digest, String)>, OciError> {
    let digest = match resolve(oci, repository, reference).await {
        Ok(digest) => digest,
        Err(OciError::ManifestUnknown) => return Ok(None),
        Err(error) => return Err(error),
    };
    let media_type = oci
        .manifests
        .media_type(repository, &digest)
        .await
        .map_err(|error| {
            tracing::error!(%error, "the manifests failed a request");
            OciError::Unavailable
        })?;
    Ok(media_type.map(|media_type| (digest, media_type)))
}

async fn resolve<R, M: Manifests, S, T, G, E>(
    oci: &Oci<R, M, S, T, G, E>,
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

fn media_type_of(declared: Option<&str>, document: &serde_json::Value) -> Result<String, OciError> {
    declared
        .filter(|declared| !declared.is_empty())
        .or_else(|| document["mediaType"].as_str())
        .map(str::to_owned)
        .ok_or(OciError::ManifestInvalid)
}

/// Whether `media_type` is one of an image's manifest, which names its config, rather than an
/// index's.
fn is_an_image_manifest(media_type: &str) -> bool {
    OCI_MANIFEST_TYPES.contains(&media_type) && !OCI_INDEX_TYPES.contains(&media_type)
}

/// How a manifest comes into a repository.
#[derive(Clone, Copy)]
pub(super) enum Arrival {
    /// Pushed, by this principal: what it lists as an index was pushed before.
    Pushed(PrincipalId),
    /// Pulled through from an upstream: what it lists comes once it is asked for.
    PulledThrough { has_attachments_to_ask: bool },
}

/// Records a manifest under `repository` once every blob it references is held there, and what a
/// pushed one lists.
pub(super) async fn store<M: Manifests, S: BlobStore>(
    manifests: &M,
    store: &S,
    repository: &RepositoryName,
    reference: &str,
    bytes: &[u8],
    declared_type: Option<&str>,
    arrival: Arrival,
) -> Result<PushedManifest, OciError> {
    let digest = digest_of(bytes);
    let tag = tag_of(reference, &digest)?;
    let document: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| OciError::ManifestInvalid)?;
    let media_type = media_type_of(declared_type, &document)?;
    if is_an_image_manifest(&media_type) {
        ImageManifest::read(bytes)
            .map_err(|unreadable| OciError::ManifestUnreadable(unreadable.to_string()))?;
    }
    let blobs = digests_of(&document, &["layers"], true)?;
    let lists = digests_of(&document, &["manifests"], false)?;
    let is_pulled_through = matches!(arrival, Arrival::PulledThrough { .. });
    let (pushed_by, counted, has_attachments_to_ask) = match arrival {
        Arrival::Pushed(principal) => (principal, lists.clone(), false),
        Arrival::PulledThrough {
            has_attachments_to_ask,
        } => (PrincipalId::SYSTEM, Vec::new(), has_attachments_to_ask),
    };
    for blob in &blobs {
        let is_held = manifests.holds(repository, blob).await.map_err(|error| {
            tracing::error!(%error, "the manifests failed a request");
            OciError::Unavailable
        })?;
        if !is_held || !store.exists(blob).await.map_err(unavailable)? {
            return Err(OciError::ManifestBlobUnknown);
        }
    }
    for manifest in &counted {
        let pushed_here = manifests
            .media_type(repository, manifest)
            .await
            .map_err(|error| {
                tracing::error!(%error, "the manifests failed a request");
                OciError::Unavailable
            })?;
        if pushed_here.is_none() {
            return Err(OciError::ManifestBlobUnknown);
        }
    }
    store.put(&digest, bytes).await.map_err(unavailable)?;
    let subject = subject_of(&document, &digest, &media_type, bytes.len())?;
    let pushed = PushedManifest {
        repository: repository.clone(),
        digest,
        media_type,
        tag,
        subject,
        references: blobs.into_iter().chain(counted).collect(),
        lists,
        has_attachments_to_ask,
        is_pulled_through,
        pushed_by,
    };
    manifests
        .record(&pushed)
        .await
        .map_err(|error| match error {
            ManifestsError::BlobNotHeld(_) => OciError::ManifestBlobUnknown,
            ManifestsError::TagImmutable(_) => OciError::TagImmutable,
            ManifestsError::QuotaExceeded => OciError::QuotaExceeded,
            ManifestsError::Unavailable(_) => {
                tracing::error!(%error, "the manifests failed a request");
                OciError::Unavailable
            }
        })?;
    Ok(pushed)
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
