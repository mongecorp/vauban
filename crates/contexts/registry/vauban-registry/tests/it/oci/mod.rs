#![allow(dead_code, reason = "each test binary uses part of the fixture")]

//! A registry over a real database and an in-memory store, and a client to talk to it.

mod memory_store;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode};
use axum::response::IntoResponse;
use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use std::collections::{HashMap, HashSet};
use tower::ServiceExt;

use vauban_identity_contract::{Action, Caller, IdentityError, PrincipalId, Sessions};
use vauban_memory_budget::MemoryBudget;
use vauban_policy_contract::{DenialReference, Enforcement, PromotionDecision, PromotionGate};
use vauban_public_origin::PublicOrigin;
use vauban_registry::application::port::{
    Access, Asking, AuditTrail, Manifests, MissingManifests, Repositories, RepositoryAccess,
    TagUpstream,
};
use vauban_registry::application::port::{MavenFiles, PackageVersions, PackageVersionsError};
use vauban_registry::application::{
    ChecksumRefused, DeployRefused, Deployed, DownloadPlaces, Downloaded, FetchedImages, IdleSweep,
    ListedImages, MavenDeployment, MavenDownload, MavenDownloaded, MavenPullThrough,
    PackageDeprecation, PackageDownload, PackagePublication, PackagePullThrough, PackageReading,
    PackageReadingUnavailable, PackageTagging, PublishRefused, PulledManifests, ReferrerAttachment,
    TagRefreshes, UpstreamTags, WITHDRAWAL_WINDOW, apply_retention, declare_repositories,
    expire_idle_uploads, flush_pulls, keep_flushing,
};
use vauban_registry::contract::ArtefactIngested;
use vauban_registry::domain::{
    ArtifactVersions, FileChecksums, HeldVersion, KeptVersion, ListedVersion, MavenChecksum,
    MavenCoordinates, PublishedVersion, Repository, RepositoryDeclaration, RepositoryId,
    RepositoryName, SnapshotVersions, TagName, Upstream,
};
use vauban_registry::infrastructure::StoredJsonDocuments;
use vauban_registry::infrastructure::followed_tags::JoinedTags;
use vauban_registry::infrastructure::http::{
    Oci, Promotions, RemoteFetches, UpstreamDownloads, promotions_router, router,
};
use vauban_registry::infrastructure::npm_upstream::HttpPackageUpstream;
use vauban_registry::infrastructure::postgres::{
    PostgresArtefactHoldings, PostgresManifests, PostgresMavenFiles, PostgresPackageVersions,
    PostgresPlacements, PostgresPullLog, PostgresRemoteMavenVersions, PostgresRepositories,
    PostgresUpstreamPackuments,
};
use vauban_registry::infrastructure::upstream::HttpUpstream;
use vauban_storage::contract::{
    BlobStore, BlobStoreError, BlobUploads, Digest, Stored, UploadError, UploadId,
};

use memory_store::MemoryStore;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

/// A registry served over TCP, as an upstream is.
pub struct Served {
    address: std::net::SocketAddr,
    task: tokio::task::JoinHandle<()>,
    requests: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl Served {
    /// The upstream address of one of its repositories, as a remote is declared with it.
    pub fn repository_url(&self, repository: &str) -> String {
        format!("http://{}/{repository}", self.address)
    }

    /// The host and port, as a Docker config names a registry.
    pub fn host(&self) -> String {
        self.address.to_string()
    }

    /// How many requests reached it.
    pub fn requests(&self) -> usize {
        self.requests.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The upstream address of the whole registry.
    pub fn registry_url(&self) -> String {
        format!("http://{}", self.address)
    }

    pub fn stop(self) {
        self.task.abort();
    }
}

/// Requests an upstream answers, or holds back when told to.
#[derive(Clone)]
pub struct HeldBack {
    released: std::sync::Arc<tokio::sync::watch::Sender<bool>>,
    asked: std::sync::Arc<tokio::sync::watch::Sender<usize>>,
}

impl Default for HeldBack {
    fn default() -> Self {
        Self {
            released: tokio::sync::watch::Sender::new(true).into(),
            asked: tokio::sync::watch::Sender::new(0).into(),
        }
    }
}

impl HeldBack {
    async fn wait(&self) {
        self.asked.send_modify(|asked| *asked += 1);
        let mut released = self.released.subscribe();
        let _ = released.wait_for(|is_released| *is_released).await;
    }

    /// Holds back every request from now on, counting them.
    pub fn hold(&self) {
        self.asked.send_replace(0);
        self.released.send_replace(false);
    }

    pub fn release(&self) {
        self.released.send_replace(true);
    }

    /// Completes once a request is held back.
    pub async fn holds_one(&self) {
        self.holds(1).await;
    }

    /// Completes once `count` requests are held back.
    pub async fn holds(&self, count: usize) {
        let mut asked = self.asked.subscribe();
        let held = asked.wait_for(|asked| *asked >= count);
        tokio::time::timeout(std::time::Duration::from_secs(5), held)
            .await
            .expect("the requests are held back")
            .expect("the upstream goes on counting");
    }

    /// How many requests came since they are held back.
    pub fn asked(&self) -> usize {
        *self.asked.borrow()
    }
}

fn sent_slowly(content: axum::body::Bytes, pause: std::time::Duration, cut: usize) -> Body {
    let bytes = futures_util::stream::unfold((content, 0), move |(content, sent)| async move {
        if sent == cut {
            std::future::pending::<()>().await;
        }
        tokio::time::sleep(pause).await;
        let byte = (sent < content.len()).then(|| content.slice(sent..sent + 1))?;
        Some((Ok::<_, std::convert::Infallible>(byte), (content, sent + 1)))
    });
    Body::from_stream(bytes)
}

/// An upstream that takes a request and never answers it.
pub async fn upstream_that_never_answers() -> Served {
    serve(Router::new().fallback(std::future::pending::<StatusCode>)).await
}

/// The address of an upstream whose queue of connections is full, so that none more is taken; for
/// as long as what comes with it is held.
pub async fn upstream_that_takes_no_connection() -> (String, impl Sized) {
    let socket = tokio::net::TcpSocket::new_v4().expect("a socket");
    let any = "127.0.0.1:0".parse().expect("an address");
    socket.bind(any).expect("a local port");
    let listener = socket.listen(1).expect("a listener");
    let address = listener.local_addr().expect("a bound address");
    let mut queued = Vec::new();
    while let Ok(connected) = tokio::time::timeout(
        std::time::Duration::from_millis(200),
        tokio::net::TcpStream::connect(address),
    )
    .await
    {
        queued.push(connected.expect("a connection is queued"));
    }
    (format!("http://{address}/library/app"), (listener, queued))
}

pub async fn serve(router: Router) -> Served {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a local port");
    let address = listener.local_addr().expect("a bound address");
    let requests = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = requests.clone();
    let router = router.layer(axum::middleware::from_fn(
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            next.run(request)
        },
    ));
    let task = tokio::spawn(async move {
        axum::serve(listener, router)
            .await
            .expect("the upstream serves");
    });
    Served {
        address,
        task,
        requests,
    }
}

/// The token service and the registry behind it, as Docker Hub arranges them.
async fn bearer_gate(
    request: axum::extract::Request,
    next: axum::middleware::Next,
    expected: &str,
) -> axum::response::Response {
    let (authorization, host) = {
        let header = |name: &str| {
            request
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_owned()
        };
        (header("authorization"), header("host"))
    };
    if request.uri().path() == "/token" {
        return match authorization == expected {
            true => axum::Json(serde_json::json!({ "token": "granted" })).into_response(),
            false => StatusCode::UNAUTHORIZED.into_response(),
        };
    }
    if authorization != "Bearer granted" {
        let challenge = format!(
            "Bearer realm=\"http://{host}/token\",service=\"test\",scope=\"repository:any:pull\""
        );
        return (StatusCode::UNAUTHORIZED, [("www-authenticate", challenge)]).into_response();
    }
    let mut request = request;
    request.headers_mut().remove("authorization");
    next.run(request).await
}

/// A token service on a host of its own: it grants a token to every request, and keeps the
/// `Authorization` each request carried.
pub struct TokenService {
    served: Served,
    authorizations: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl TokenService {
    pub async fn start() -> Self {
        let authorizations = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let kept = authorizations.clone();
        let service = Router::new().route(
            "/token",
            axum::routing::get(move |headers: axum::http::HeaderMap| {
                let kept = kept.clone();
                async move {
                    let authorization = headers
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or_default()
                        .to_owned();
                    kept.lock()
                        .expect("the token service's record")
                        .push(authorization);
                    axum::Json(serde_json::json!({ "token": "granted" }))
                }
            }),
        );
        Self {
            served: serve(service).await,
            authorizations,
        }
    }

    /// The host and port, as a Docker config names it.
    pub fn host(&self) -> String {
        self.served.host()
    }

    /// Every distinct `Authorization` its token requests carried, empty when one carried none.
    pub fn authorizations(&self) -> std::collections::BTreeSet<String> {
        self.authorizations
            .lock()
            .expect("the token service's record")
            .iter()
            .cloned()
            .collect()
    }
}

/// A registry that wants a token from the service at `realm`.
async fn realm_gate(
    request: axum::extract::Request,
    next: axum::middleware::Next,
    realm: &str,
) -> axum::response::Response {
    let is_granted = request
        .headers()
        .get("authorization")
        .is_some_and(|value| value == "Bearer granted");
    if !is_granted {
        let challenge = format!("Bearer realm=\"{realm}\",service=\"test\"");
        return (StatusCode::UNAUTHORIZED, [("www-authenticate", challenge)]).into_response();
    }
    let mut request = request;
    request.headers_mut().remove("authorization");
    next.run(request).await
}

/// An upstream answering every manifest request with a manifest `size` bytes long.
pub async fn upstream_serving_a_manifest_of(size: usize) -> Served {
    let manifest = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": OCI_INDEX,
        "manifests": [],
        "annotations": { "padding": "x".repeat(size) },
    })
    .to_string();
    serve(Router::new().fallback(move || {
        let manifest = manifest.clone();
        async move { ([("content-type", OCI_INDEX)], manifest) }
    }))
    .await
}

/// An upstream answering every reference with an image manifest that names no config.
pub async fn upstream_serving_an_image_manifest_naming_no_config() -> Served {
    let manifest =
        serde_json::json!({ "schemaVersion": 2, "mediaType": OCI_MANIFEST, "layers": [] })
            .to_string();
    serve(Router::new().fallback(move || {
        let manifest = manifest.clone();
        async move { ([("content-type", OCI_MANIFEST)], manifest) }
    }))
    .await
}

/// An upstream whose tag `deep` names an index of an index, `depth` indexes deep.
pub async fn upstream_serving_indexes_nested(depth: usize) -> Served {
    let mut by_reference = HashMap::new();
    let mut inner: Option<(String, usize)> = None;
    for _ in 0..depth {
        let listed: Vec<serde_json::Value> = inner
            .iter()
            .map(|(digest, size)| {
                serde_json::json!({ "mediaType": OCI_INDEX, "digest": digest, "size": size })
            })
            .collect();
        let index = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_INDEX,
            "manifests": listed,
        })
        .to_string();
        let digest = blob_digest(index.as_bytes());
        inner = Some((digest.clone(), index.len()));
        by_reference.insert(digest, index);
    }
    let (top, _) = inner.expect("at least one index");
    by_reference.insert("deep".to_owned(), by_reference[&top].clone());
    let by_reference = std::sync::Arc::new(by_reference);
    serve(Router::new().fallback(move |uri: axum::http::Uri| {
        let by_reference = by_reference.clone();
        async move {
            let reference = uri.path().rsplit('/').next().unwrap_or_default().to_owned();
            match by_reference.get(&reference) {
                Some(index) => ([("content-type", OCI_INDEX)], index.clone()).into_response(),
                None => StatusCode::NOT_FOUND.into_response(),
            }
        }
    }))
    .await
}

/// An upstream serving, as `wide`, one index that lists `count` indexes of its own.
pub async fn upstream_serving_an_index_listing(count: usize) -> Served {
    let mut by_reference = HashMap::new();
    let mut listed = Vec::new();
    for child in 0..count {
        let index = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_INDEX,
            "manifests": [],
            "annotations": { "child": child.to_string() },
        })
        .to_string();
        let digest = blob_digest(index.as_bytes());
        listed.push(
            serde_json::json!({ "mediaType": OCI_INDEX, "digest": digest, "size": index.len() }),
        );
        by_reference.insert(digest, index);
    }
    let top = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": OCI_INDEX,
        "manifests": listed,
    })
    .to_string();
    by_reference.insert("wide".to_owned(), top);
    let by_reference = std::sync::Arc::new(by_reference);
    serve(Router::new().fallback(move |uri: axum::http::Uri| {
        let by_reference = by_reference.clone();
        async move {
            let reference = uri.path().rsplit('/').next().unwrap_or_default().to_owned();
            match by_reference.get(&reference) {
                Some(index) => ([("content-type", OCI_INDEX)], index.clone()).into_response(),
                None => StatusCode::NOT_FOUND.into_response(),
            }
        }
    }))
    .await
}

pub fn base64(text: &str) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::new();
    for chunk in text.as_bytes().chunks(3) {
        let triple = chunk.iter().enumerate().fold(0u32, |all, (at, byte)| {
            all | u32::from(*byte) << (16 - 8 * at)
        });
        for at in 0..4 {
            match at <= chunk.len() {
                true => encoded.push(ALPHABET[(triple >> (18 - 6 * at) & 63) as usize] as char),
                false => encoded.push('='),
            }
        }
    }
    encoded
}

/// A Docker `config.json` granting `user` and `password` on `host`.
pub fn docker_config(host: &str, user: &str, password: &str) -> String {
    serde_json::json!({ "auths": { host: { "auth": base64(&format!("{user}:{password}")) } } })
        .to_string()
}

pub const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
const OCI_EMPTY: &str = "application/vnd.oci.empty.v1+json";

/// What the registry accounted for, as the audit trail heard it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Accounted {
    TagMoveRefused {
        repository: String,
        digest: String,
        tag: String,
    },
    ManifestDeleted {
        repository: String,
        digest: String,
    },
    ManifestExpired {
        repository: String,
        digest: String,
    },
    TagFollowedUpstream {
        repository: String,
        tag: String,
        digest: String,
    },
    Promoted {
        repository: String,
        digest: String,
    },
    PromotionRefused {
        repository: String,
        digest: String,
    },
    PullRefused {
        repository: String,
        digest: String,
        refusal: String,
    },
    EnforcementDeclared {
        repository: String,
        is_enforced: bool,
    },
    RetirementDeclared {
        repository: String,
        is_retired: bool,
    },
    DeclaredItself {
        repository: String,
    },
    UpstreamDeclared {
        repository: String,
        upstream: String,
    },
    MembersDeclared {
        repository: String,
        members: Vec<String>,
    },
    PackageTagSet {
        repository: String,
        package: String,
        tag: String,
        tarball: String,
    },
    PackageTagRemoved {
        repository: String,
        package: String,
        tag: String,
        tarball: String,
    },
    PackageRepublishRefused {
        repository: String,
        package: String,
        tarball: String,
    },
    PackageDeprecated {
        repository: String,
        package: String,
        version: String,
        tarball: String,
    },
    PackageUndeprecated {
        repository: String,
        package: String,
        version: String,
        tarball: String,
    },
}

impl RecordingTrail {
    /// What was accounted, in order.
    pub fn accounted(&self) -> Vec<Accounted> {
        self.0.lock().expect("an unpoisoned trail").clone()
    }

    /// Who each event was accounted to, in order.
    pub fn actors(&self) -> Vec<Caller> {
        self.1.lock().expect("an unpoisoned trail").clone()
    }
}

/// An audit trail that remembers what it was told.
#[derive(Clone, Default)]
pub struct RecordingTrail(
    std::sync::Arc<std::sync::Mutex<Vec<Accounted>>>,
    std::sync::Arc<std::sync::Mutex<Vec<Caller>>>,
);

impl RecordingTrail {
    fn keep(&self, accounted: Accounted) {
        self.0.lock().expect("an unpoisoned trail").push(accounted);
    }
}

impl AuditTrail for RecordingTrail {
    async fn package_republish_refused(
        &self,
        actor: &Caller,
        repository: &Repository,
        package: &str,
        tarball: &Digest,
    ) {
        self.1
            .lock()
            .expect("an unpoisoned trail")
            .push(actor.clone());
        self.keep(Accounted::PackageRepublishRefused {
            repository: repository.name().to_string(),
            package: package.to_owned(),
            tarball: tarball.to_string(),
        });
    }

    async fn package_tag_set(
        &self,
        actor: &Caller,
        repository: &Repository,
        package: &str,
        tag: &str,
        tarball: &Digest,
    ) {
        self.1
            .lock()
            .expect("an unpoisoned trail")
            .push(actor.clone());
        self.keep(Accounted::PackageTagSet {
            repository: repository.name().to_string(),
            package: package.to_owned(),
            tag: tag.to_owned(),
            tarball: tarball.to_string(),
        });
    }

    async fn package_tag_removed(
        &self,
        actor: &Caller,
        repository: &Repository,
        package: &str,
        tag: &str,
        tarball: &Digest,
    ) {
        self.1
            .lock()
            .expect("an unpoisoned trail")
            .push(actor.clone());
        self.keep(Accounted::PackageTagRemoved {
            repository: repository.name().to_string(),
            package: package.to_owned(),
            tag: tag.to_owned(),
            tarball: tarball.to_string(),
        });
    }

    async fn package_deprecated(
        &self,
        actor: &Caller,
        repository: &Repository,
        package: &str,
        version: &str,
        tarball: &Digest,
    ) {
        self.1
            .lock()
            .expect("an unpoisoned trail")
            .push(actor.clone());
        self.keep(Accounted::PackageDeprecated {
            repository: repository.name().to_string(),
            package: package.to_owned(),
            version: version.to_owned(),
            tarball: tarball.to_string(),
        });
    }

    async fn package_undeprecated(
        &self,
        actor: &Caller,
        repository: &Repository,
        package: &str,
        version: &str,
        tarball: &Digest,
    ) {
        self.1
            .lock()
            .expect("an unpoisoned trail")
            .push(actor.clone());
        self.keep(Accounted::PackageUndeprecated {
            repository: repository.name().to_string(),
            package: package.to_owned(),
            version: version.to_owned(),
            tarball: tarball.to_string(),
        });
    }

    async fn tag_move_refused(
        &self,
        actor: &Caller,
        repository: &Repository,
        digest: &Digest,
        tag: &str,
    ) {
        self.1
            .lock()
            .expect("an unpoisoned trail")
            .push(actor.clone());
        self.keep(Accounted::TagMoveRefused {
            repository: repository.name().to_string(),
            digest: digest.to_string(),
            tag: tag.to_owned(),
        });
    }

    async fn manifest_deleted(&self, actor: &Caller, repository: &Repository, digest: &Digest) {
        self.1
            .lock()
            .expect("an unpoisoned trail")
            .push(actor.clone());
        self.keep(Accounted::ManifestDeleted {
            repository: repository.name().to_string(),
            digest: digest.to_string(),
        });
    }

    async fn tag_followed_upstream(&self, repository: &Repository, tag: &TagName, digest: &Digest) {
        self.keep(Accounted::TagFollowedUpstream {
            repository: repository.name().to_string(),
            tag: tag.to_string(),
            digest: digest.to_string(),
        });
    }

    async fn manifest_expired(&self, repository: &Repository, digest: &Digest) {
        self.keep(Accounted::ManifestExpired {
            repository: repository.name().to_string(),
            digest: digest.to_string(),
        });
    }

    async fn promoted(&self, actor: &Caller, target: &Repository, digest: &Digest) {
        self.1
            .lock()
            .expect("an unpoisoned trail")
            .push(actor.clone());
        self.keep(Accounted::Promoted {
            repository: target.name().to_string(),
            digest: digest.to_string(),
        });
    }

    async fn pull_refused(
        &self,
        reader: &Caller,
        repository: &Repository,
        digest: &Digest,
        refusal: &DenialReference,
    ) -> bool {
        self.1
            .lock()
            .expect("an unpoisoned trail")
            .push(reader.clone());
        self.keep(Accounted::PullRefused {
            repository: repository.name().to_string(),
            digest: digest.to_string(),
            refusal: refusal.as_str().to_owned(),
        });
        true
    }

    async fn promotion_refused(&self, actor: &Caller, target: &Repository, digest: &Digest) {
        self.1
            .lock()
            .expect("an unpoisoned trail")
            .push(actor.clone());
        self.keep(Accounted::PromotionRefused {
            repository: target.name().to_string(),
            digest: digest.to_string(),
        });
    }

    async fn enforcement_enabled(&self, _: &Caller, _: &Repository) {
        unreachable!("the registry's protocol enforces nothing")
    }

    async fn enforcement_disabled(&self, _: &Caller, _: &Repository) {
        unreachable!("the registry's protocol enforces nothing")
    }

    async fn enforcement_declared(&self, repository: &Repository, is_enforced: bool) {
        self.keep(Accounted::EnforcementDeclared {
            repository: repository.name().to_string(),
            is_enforced,
        });
    }

    async fn declared_itself(&self, repository: &Repository) {
        self.keep(Accounted::DeclaredItself {
            repository: repository.name().to_string(),
        });
    }

    async fn retirement_declared(&self, repository: &Repository, is_retired: bool) {
        self.keep(Accounted::RetirementDeclared {
            repository: repository.name().to_string(),
            is_retired,
        });
    }

    async fn upstream_declared(&self, repository: &Repository, upstream: &Upstream) {
        self.keep(Accounted::UpstreamDeclared {
            repository: repository.name().to_string(),
            upstream: upstream.to_string(),
        });
    }

    async fn members_declared(&self, repository: &Repository, members: &[RepositoryName]) {
        self.keep(Accounted::MembersDeclared {
            repository: repository.name().to_string(),
            members: members.iter().map(ToString::to_string).collect(),
        });
    }
}

/// A session names the holder whose bearer its cookie carries, as `vauban_session=<bearer>`.
impl Sessions for DecidedAccess {
    async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
        let Some(bearer) = cookie_header.strip_prefix("vauban_session=") else {
            return Ok(None);
        };
        let holders = self.holders.lock().expect("an unpoisoned set of holders");
        Ok(holders.get(bearer).map(|(caller, _)| caller.clone()))
    }
}

/// A promotion gate answering as a test decides, remembering what it was asked.
#[derive(Clone)]
pub struct AskedGate {
    decision: PromotionDecision,
    of_one: std::sync::Arc<std::sync::Mutex<Option<(String, PromotionDecision)>>>,
    asked: std::sync::Arc<std::sync::Mutex<Vec<(String, uuid::Uuid, String)>>>,
}

impl AskedGate {
    pub fn deciding(decision: PromotionDecision) -> Self {
        Self {
            decision,
            of_one: Default::default(),
            asked: Default::default(),
        }
    }

    /// Decides otherwise of the artefact under `digest` from now on.
    pub fn decides_of(&self, digest: &str, decision: PromotionDecision) {
        *self.of_one.lock().expect("an unpoisoned gate") = Some((digest.to_owned(), decision));
    }

    /// Each repository, authority and digest it was asked about, in order.
    pub fn asked(&self) -> Vec<(String, uuid::Uuid, String)> {
        self.asked.lock().expect("an unpoisoned gate").clone()
    }
}

impl PromotionGate for AskedGate {
    async fn on_promotion(
        &self,
        repository: &str,
        authority: uuid::Uuid,
        digest: &Digest,
        _: time::OffsetDateTime,
        _: Option<&Digest>,
    ) -> PromotionDecision {
        self.asked.lock().expect("an unpoisoned gate").push((
            repository.to_owned(),
            authority,
            digest.to_string(),
        ));
        match &*self.of_one.lock().expect("an unpoisoned gate") {
            Some((one, decision)) if *one == digest.to_string() => decision.clone(),
            _ => self.decision.clone(),
        }
    }
}

/// Bearer tokens a test handed out: who each names, and what that principal holds.
type Holders = HashMap<String, (Caller, HashSet<(RepositoryId, Action)>)>;

/// Who may do what, as a test decides it, counting how often it is asked.
#[derive(Clone)]
pub struct DecidedAccess {
    readable: Readable,
    holders: std::sync::Arc<std::sync::Mutex<Holders>>,
    asked: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

#[derive(Clone)]
pub enum Readable {
    /// Anyone may do anything: what every test not about access runs under.
    Everything,
    /// Anyone may read the repositories whose grants are these, by the declared repository's id.
    Only(HashSet<RepositoryId>),
    /// Neither who asks, when they bear a token, nor what they may do can be told.
    Undecidable,
    /// Anyone may read the repositories whose grants are these; what they may do in any other
    /// cannot be told.
    UndecidableBeyond(HashSet<RepositoryId>),
}

impl DecidedAccess {
    fn new(readable: Readable) -> Self {
        Self {
            readable,
            holders: Default::default(),
            asked: Default::default(),
        }
    }
}

impl RepositoryAccess for DecidedAccess {
    async fn caller(&self, bearer: Option<&str>) -> Asking {
        let Some(bearer) = bearer else {
            return Asking::As(Caller::anonymous());
        };
        if matches!(self.readable, Readable::Undecidable) {
            return Asking::Undecidable;
        }
        let holders = self.holders.lock().expect("an unpoisoned set of holders");
        holders
            .get(bearer)
            .map_or(Asking::Nobody, |(caller, _)| Asking::As(caller.clone()))
    }

    async fn decide(&self, caller: &Caller, action: Action, repository: &Repository) -> Access {
        self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let anyone: HashSet<(RepositoryId, Action)> = match &self.readable {
            Readable::Everything => return Access::Granted,
            Readable::Undecidable => return Access::Undecidable,
            Readable::UndecidableBeyond(authorities) => {
                return match authorities.contains(&repository.authority()) {
                    true => Access::Granted,
                    false => Access::Undecidable,
                };
            }
            Readable::Only(authorities) => authorities
                .iter()
                .map(|authority| (*authority, Action::Read))
                .collect(),
        };
        let asked = (repository.authority(), action);
        let holds = self
            .holders
            .lock()
            .expect("an unpoisoned set of holders")
            .values()
            .any(|(holder, grants)| holder == caller && grants.contains(&asked));
        if holds || anyone.contains(&asked) {
            Access::Granted
        } else {
            Access::Refused
        }
    }
}

pub struct Registry {
    pub name: String,
    access: DecidedAccess,
    trail: RecordingTrail,
    router: Router,
    store: std::sync::Arc<MemoryStore>,
    pool: PgPool,
    pulled: std::sync::Arc<PulledManifests>,
    /// What a remote Maven repository pulls its files through, one pull of a file at a time.
    pull_through: MavenPullThrough<HttpUpstream, PostgresRemoteMavenVersions>,
}

/// An OCI image manifest over a config and layers, as its bytes.
pub fn image_manifest(config: &str, layers: &[&str]) -> Vec<u8> {
    let descriptor = |digest: &str, media_type: &str| serde_json::json!({ "mediaType": media_type, "digest": digest, "size": 1 });
    let layers: Vec<_> = layers
        .iter()
        .map(|digest| descriptor(digest, "application/vnd.oci.image.layer.v1.tar"))
        .collect();
    serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "config": descriptor(config, "application/vnd.oci.image.config.v1+json"),
        "layers": layers,
    }))
    .expect("a manifest serialises")
}

pub struct Response {
    pub status: StatusCode,
    headers: axum::http::HeaderMap,
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }

    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).expect("a JSON body")
    }

    pub fn error_code(&self) -> Option<String> {
        let errors: serde_json::Value = serde_json::from_slice(&self.body).ok()?;
        errors["errors"][0]["code"].as_str().map(str::to_owned)
    }

    pub fn error_message(&self) -> Option<String> {
        let errors: serde_json::Value = serde_json::from_slice(&self.body).ok()?;
        errors["errors"][0]["message"].as_str().map(str::to_owned)
    }
}

/// Content and its digest, written as the specification spells it.
pub fn blob(size: usize) -> (String, Vec<u8>) {
    let seed = uuid::Uuid::now_v7().into_bytes();
    let content: Vec<u8> = seed.iter().copied().cycle().take(size).collect();
    (blob_digest(&content), content)
}

pub fn blob_digest(content: &[u8]) -> String {
    let hex: String = Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
}

/// An image index over platform manifests, each given as its bytes and digest.
pub fn image_index(manifests: &[(&[u8], &str)]) -> Vec<u8> {
    let listed: Vec<_> = manifests
        .iter()
        .map(|(bytes, digest)| {
            serde_json::json!({
                "mediaType": OCI_MANIFEST,
                "digest": digest,
                "size": bytes.len(),
                "platform": { "architecture": "amd64", "os": "linux" },
            })
        })
        .collect();
    serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": OCI_INDEX,
        "manifests": listed,
    }))
    .expect("an index serialises")
}

/// An artifact manifest that refers to `subject`, typed `artifact_type`, over the empty config.
pub fn referrer_manifest(
    subject: &[u8],
    subject_digest: &str,
    artifact_type: &str,
    empty_config: &str,
) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "artifactType": artifact_type,
        "config": { "mediaType": OCI_EMPTY, "digest": empty_config, "size": 2 },
        "layers": [{ "mediaType": OCI_EMPTY, "digest": empty_config, "size": 2 }],
        "subject": { "mediaType": OCI_MANIFEST, "digest": subject_digest, "size": subject.len() },
        "annotations": { "org.example.nonce": uuid::Uuid::now_v7().to_string() },
    }))
    .expect("a manifest serialises")
}

const DOWNLOADED_AT_ONCE: usize = 4;

fn downloads() -> UpstreamDownloads {
    UpstreamDownloads::new(HttpUpstream::new(), DOWNLOADED_AT_ONCE)
}

impl Registry {
    pub async fn start() -> Self {
        let name = format!("push/{}", uuid::Uuid::now_v7().simple());
        Self::declaring(name.clone(), &name).await
    }

    /// A registry whose one repository is a remote of `upstream`.
    pub async fn mirroring(upstream: &str) -> Self {
        let name = format!("remote/{}", uuid::Uuid::now_v7().simple());
        Self::declaring(name.clone(), &format!("{name}={upstream}")).await
    }

    /// The same, giving up on an upstream it cannot connect to, or that is silent, for `patience`.
    pub async fn mirroring_no_longer_than(upstream: &str, patience: std::time::Duration) -> Self {
        let name = format!("remote/{}", uuid::Uuid::now_v7().simple());
        let client = HttpUpstream::new().giving_up_after(patience, patience);
        Self::declaring_with(name.clone(), &format!("{name}={upstream}"), client).await
    }

    /// The same, waiting `longest` at most for what is attached to an image.
    pub async fn mirroring_asking_within(upstream: &str, longest: std::time::Duration) -> Self {
        let name = format!("remote/{}", uuid::Uuid::now_v7().simple());
        let downloads = downloads().asking_for_attachments_within(longest);
        let declaration = format!("{name}={upstream}");
        Self::declaring_each(name, &[declaration], downloads).await
    }

    /// The same, downloading `at_once` blobs at most from its upstreams.
    pub async fn mirroring_at_most(upstream: &str, at_once: usize) -> Self {
        let name = format!("remote/{}", uuid::Uuid::now_v7().simple());
        let downloads = UpstreamDownloads::new(HttpUpstream::new(), at_once);
        let declaration = format!("{name}={upstream}");
        Self::declaring_each(name, &[declaration], downloads).await
    }

    /// A registry declaring each of `declarations`, downloading `at_once` blobs at most from its
    /// upstreams.
    pub async fn declaring_at_most(declarations: &[String; 2], at_once: usize) -> Self {
        let name = declarations[0]
            .split('=')
            .next()
            .expect("a name")
            .to_owned();
        let downloads = UpstreamDownloads::new(HttpUpstream::new(), at_once);
        Self::declaring_each(name, declarations, downloads).await
    }

    /// The same, signing in to the upstream with a Docker config's credentials.
    pub async fn mirroring_with(upstream: &str, docker_config: &str) -> Self {
        let name = format!("remote/{}", uuid::Uuid::now_v7().simple());
        let client =
            HttpUpstream::with_docker_config(docker_config).expect("a valid Docker config");
        Self::declaring_with(name.clone(), &format!("{name}={upstream}"), client).await
    }

    /// A registry declaring `declaration`, its Maven files pulled through signed in with a Docker
    /// config's credentials.
    pub async fn declaring_with_docker_config(declaration: &str, docker_config: &str) -> Self {
        let mut registry = Self::declaring_all(&[declaration.to_owned()]).await;
        registry.pull_through = MavenPullThrough::new(
            HttpUpstream::with_docker_config(docker_config).expect("a valid Docker config"),
            PostgresRemoteMavenVersions::new(registry.pool.clone()),
        );
        registry
    }

    async fn declaring(name: String, declaration: &str) -> Self {
        Self::declaring_with(name, declaration, HttpUpstream::new()).await
    }

    /// A registry declaring each of `declarations`, named for the first.
    pub async fn declaring_all(declarations: &[String]) -> Self {
        let name = declarations[0]
            .split(['=', ';'])
            .next()
            .expect("a name")
            .to_owned();
        Self::declaring_each(name, declarations, downloads()).await
    }

    async fn declaring_with(name: String, declaration: &str, upstream: HttpUpstream) -> Self {
        let downloads = UpstreamDownloads::new(upstream, DOWNLOADED_AT_ONCE);
        Self::declaring_each(name, &[declaration.to_owned()], downloads).await
    }

    /// A registry declaring each of `declarations`, where only `readable` may be read.
    pub async fn guarded(declarations: &[String], readable: &[&str]) -> Self {
        let registry = Self::declaring_all(declarations).await;
        let authorities = registry.authorities_of(readable).await;
        registry.deciding(Readable::Only(authorities))
    }

    /// A registry declaring each of `declarations`, where `readable` may be read and whether any
    /// other may cannot be told.
    pub async fn undecided_beyond(declarations: &[String], readable: &[&str]) -> Self {
        let registry = Self::declaring_all(declarations).await;
        let authorities = registry.authorities_of(readable).await;
        registry.deciding(Readable::UndecidableBeyond(authorities))
    }

    /// The authorities of the repositories `names` name.
    async fn authorities_of(&self, names: &[&str]) -> HashSet<RepositoryId> {
        let repositories = PostgresRepositories::new(self.pool.clone());
        let mut authorities = HashSet::new();
        for name in names {
            let repository = repositories
                .find(&name.parse().expect("a valid name"))
                .await
                .expect("the repositories answer")
                .expect("a declared repository");
            authorities.insert(repository.authority());
        }
        authorities
    }

    /// The same registry, sending clients for a token where `origin` says they reached it.
    pub fn reached_through(self, origin: PublicOrigin) -> Self {
        let router = router(
            Oci::new(
                PostgresRepositories::new(self.pool.clone()),
                PostgresManifests::new(self.pool.clone()),
                self.store.clone(),
                downloads(),
                self.trail.clone(),
                self.access.clone(),
            )
            .reached_through(origin),
        );
        Self { router, ..self }
    }

    /// The same registry, holding the manifests it is pushed within `memory`.
    pub fn within(self, memory: MemoryBudget) -> Self {
        let router = router(
            Oci::new(
                PostgresRepositories::new(self.pool.clone()),
                PostgresManifests::new(self.pool.clone()),
                self.store.clone(),
                downloads(),
                self.trail.clone(),
                self.access.clone(),
            )
            .within(memory),
        );
        Self { router, ..self }
    }

    /// The same registry, every request arriving from `peer`.
    pub fn arriving_from(self, peer: &str) -> Self {
        let peer = std::net::SocketAddr::new(peer.parse().expect("an address"), 443);
        Self {
            router: self.router.layer(MockConnectInfo(peer)),
            ..self
        }
    }

    /// The same registry, a remote's tag following its upstream once the last answer is older than
    /// `interval`.
    pub fn following_tags_after(self, interval: std::time::Duration) -> Self {
        self.following_tags_of(HttpUpstream::new(), interval, std::sync::Arc::default())
    }

    /// The same, `upstream` saying where tags point, each refresh counted in `refreshes`.
    pub fn following_tags_of<U: TagUpstream + 'static>(
        self,
        upstream: U,
        interval: std::time::Duration,
        refreshes: std::sync::Arc<TagRefreshes>,
    ) -> Self {
        let tags = JoinedTags::new(UpstreamTags {
            repositories: PostgresRepositories::new(self.pool.clone()),
            manifests: self.manifests(),
            trail: self.trail(),
            upstream,
            interval,
            fetches: self.remote_fetches(),
            documents: self.documents(),
            refreshes,
        });
        let router = router(
            Oci::new(
                PostgresRepositories::new(self.pool.clone()),
                PostgresManifests::new(self.pool.clone()),
                self.store.clone(),
                downloads(),
                self.trail.clone(),
                self.access.clone(),
            )
            .recording_pulls_in(self.pulled.clone())
            .following_tags_with(std::sync::Arc::new(tags)),
        );
        Self { router, ..self }
    }

    /// The same registry, where read access is decided as `readable` says.
    pub fn deciding(self, readable: Readable) -> Self {
        let access = DecidedAccess::new(readable);
        let router = router(
            Oci::new(
                PostgresRepositories::new(self.pool.clone()),
                PostgresManifests::new(self.pool.clone()),
                self.store.clone(),
                downloads(),
                self.trail.clone(),
                access.clone(),
            )
            .recording_pulls_in(self.pulled.clone()),
        );
        Self {
            access,
            router,
            ..self
        }
    }

    /// The same registry, its repository enforcing policy as `enforcement` decides.
    pub async fn enforced_by<E: Enforcement + 'static>(self, enforcement: E) -> Self {
        let repository = self.name.clone();
        self.enforced_in(&repository, enforcement).await
    }

    /// The same registry, `repository` enforcing policy as `enforcement` decides.
    pub async fn enforced_in<E: Enforcement + 'static>(
        self,
        repository: &str,
        enforcement: E,
    ) -> Self {
        sqlx::query("UPDATE repository SET is_enforcement_enabled = true WHERE name = $1")
            .bind(repository)
            .execute(&self.pool)
            .await
            .expect("the repository enforces policy");
        self.answered_by(enforcement)
    }

    /// The same registry, enforcing as `enforced_by` does, printing each refusal's address under
    /// `public_url`.
    pub async fn enforced_addressing_denials<E: Enforcement + 'static>(
        self,
        enforcement: E,
        public_url: &str,
    ) -> Self {
        sqlx::query("UPDATE repository SET is_enforcement_enabled = true WHERE name = $1")
            .bind(&self.name)
            .execute(&self.pool)
            .await
            .expect("the repository enforces policy");
        let router = router(
            Oci::new(
                PostgresRepositories::new(self.pool.clone()),
                PostgresManifests::new(self.pool.clone()),
                self.store.clone(),
                downloads(),
                self.trail.clone(),
                self.access.clone(),
            )
            .addressing_denials_at(public_url)
            .enforcing(enforcement),
        );
        Self { router, ..self }
    }

    /// The same registry, asking `enforcement` about pulls from repositories that enforce policy.
    pub fn answered_by<E: Enforcement + 'static>(self, enforcement: E) -> Self {
        let router = router(
            Oci::new(
                PostgresRepositories::new(self.pool.clone()),
                PostgresManifests::new(self.pool.clone()),
                self.store.clone(),
                downloads(),
                self.trail.clone(),
                self.access.clone(),
            )
            .recording_pulls_in(self.pulled.clone())
            .enforcing(enforcement),
        );
        Self { router, ..self }
    }

    /// A bearer token for a principal of its own, who may do `actions` on each repository named.
    pub async fn holder(&self, actions: &[Action], repositories: &[&str]) -> String {
        let principal = PrincipalId::from_uuid(uuid::Uuid::now_v7());
        let kept = PostgresRepositories::new(self.pool.clone());
        let mut grants = HashSet::new();
        for name in repositories {
            let repository = kept
                .find(&name.parse().expect("a valid name"))
                .await
                .expect("the repositories answer")
                .expect("a declared repository");
            for action in actions {
                grants.insert((repository.authority(), *action));
            }
        }
        let bearer = format!("bearer-{}", uuid::Uuid::now_v7().simple());
        self.access
            .holders
            .lock()
            .expect("an unpoisoned set of holders")
            .insert(
                bearer.clone(),
                (
                    Caller::unscoped(principal).through(uuid::Uuid::now_v7()),
                    grants,
                ),
            );
        bearer
    }

    /// The same registry, answering promotions as `gate` decides.
    pub fn promoting<G: PromotionGate + 'static>(self, gate: G) -> Self {
        self.promoting_within(gate, std::time::Duration::from_secs(20))
    }

    /// The same, a promotion waiting `patience` at most for what its source does not hold.
    pub fn promoting_within<G: PromotionGate + 'static>(
        self,
        gate: G,
        patience: std::time::Duration,
    ) -> Self {
        let router = self.router.clone().merge(promotions_router(
            Promotions {
                repositories: PostgresRepositories::new(self.pool.clone()),
                manifests: PostgresManifests::new(self.pool.clone()),
                documents: StoredJsonDocuments(self.store.clone()),
                images: FetchedImages {
                    listed: ListedImages {
                        manifests: PostgresManifests::new(self.pool.clone()),
                        documents: StoredJsonDocuments(self.store.clone()),
                    },
                    missing: RemoteFetches::new(
                        PostgresRepositories::new(self.pool.clone()),
                        PostgresManifests::new(self.pool.clone()),
                        self.store.clone(),
                        downloads(),
                    ),
                    patience,
                },
                trail: self.trail.clone(),
                access: self.access.clone(),
                gate,
            },
            self.access.clone(),
        ));
        Self { router, ..self }
    }

    /// Asks to promote `digest` from this registry's repository into `target` under `tag`.
    pub async fn promote(
        &self,
        target: &str,
        digest: &str,
        tag: &str,
        bearer: Option<&str>,
    ) -> Response {
        let body = serde_json::json!({ "source": self.name, "target": target, "digest": digest, "tag": tag });
        let authorization = bearer.map(|bearer| format!("Bearer {bearer}"));
        let mut headers = vec![("content-type", "application/json")];
        if let Some(authorization) = &authorization {
            headers.push(("authorization", authorization));
        }
        self.send(
            Method::POST,
            "/api/promotions",
            &headers,
            serde_json::to_vec(&body).expect("a request serialises"),
        )
        .await
    }

    /// Asks to promote as [`Self::promote`] does, from the repository named.
    pub async fn promote_from(
        &self,
        source: &str,
        target: &str,
        digest: &str,
        tag: &str,
    ) -> Response {
        let body =
            serde_json::json!({ "source": source, "target": target, "digest": digest, "tag": tag });
        self.send(
            Method::POST,
            "/api/promotions",
            &[("content-type", "application/json")],
            serde_json::to_vec(&body).expect("a request serialises"),
        )
        .await
    }

    /// Asks to promote as [`Self::promote`] does, as the person a session cookie names.
    pub async fn promote_in_session(
        &self,
        target: &str,
        digest: &str,
        tag: &str,
        cookie: &str,
    ) -> Response {
        let body = serde_json::json!({ "source": self.name, "target": target, "digest": digest, "tag": tag });
        self.send(
            Method::POST,
            "/api/promotions",
            &[("content-type", "application/json"), ("cookie", cookie)],
            serde_json::to_vec(&body).expect("a request serialises"),
        )
        .await
    }

    /// Grants the principal `bearer` names `action` on `repository` as well.
    pub async fn grant(&self, bearer: &str, action: Action, repository: &str) {
        let authority = self
            .kept(repository)
            .await
            .expect("a declared repository")
            .authority();
        self.access
            .holders
            .lock()
            .expect("an unpoisoned set of holders")
            .get_mut(bearer)
            .expect("a bearer token this registry handed out")
            .1
            .insert((authority, action));
    }

    /// A manifest by tag or digest, as `repository` serves it.
    pub async fn manifest_in(&self, repository: &str, reference: &str) -> Response {
        let uri = format!("/v2/{repository}/manifests/{reference}");
        self.send(Method::GET, &uri, &[], Vec::new()).await
    }

    /// The repository kept under `name`, if any.
    pub async fn kept(&self, name: &str) -> Option<Repository> {
        PostgresRepositories::new(self.pool.clone())
            .find(&name.parse().expect("a valid name"))
            .await
            .expect("the repositories answer")
    }

    /// The principal a bearer token from [`Registry::holder`] names.
    pub fn principal_of(&self, bearer: &str) -> PrincipalId {
        self.access
            .holders
            .lock()
            .expect("an unpoisoned set of holders")
            .get(bearer)
            .expect("a bearer token this registry handed out")
            .0
            .principal()
    }

    /// How often access was asked.
    pub fn read_checks(&self) -> usize {
        self.access.asked.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Applies `declarations` again, as a start reading a changed list.
    pub async fn redeclared(&self, declarations: &[String]) {
        let declared = declarations
            .iter()
            .map(|declaration| declaration.parse().expect("a valid declaration"))
            .collect::<Vec<RepositoryDeclaration>>();
        let repositories = PostgresRepositories::new(self.pool.clone());
        declare_repositories(&repositories, &RecordingTrail::default(), &declared)
            .await
            .expect("the repositories are declared");
    }

    async fn declaring_each(
        name: String,
        declarations: &[String],
        downloads: UpstreamDownloads,
    ) -> Self {
        let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
        let pool = PgPool::connect(&url)
            .await
            .expect("the migrated database `just up` starts");
        let repositories = PostgresRepositories::new(pool.clone());
        let declared = declarations
            .iter()
            .map(|declaration| declaration.parse().expect("a valid declaration"))
            .collect::<Vec<RepositoryDeclaration>>();
        declare_repositories(&repositories, &RecordingTrail::default(), &declared)
            .await
            .expect("the repository is declared");
        let store = std::sync::Arc::new(MemoryStore::recording_into(pool.clone()));
        let manifests = PostgresManifests::new(pool.clone());
        let trail = RecordingTrail::default();
        let access = DecidedAccess::new(Readable::Everything);
        let pulled = std::sync::Arc::new(PulledManifests::default());
        let router = router(
            Oci::new(
                repositories,
                manifests,
                store.clone(),
                downloads,
                trail.clone(),
                access.clone(),
            )
            .recording_pulls_in(pulled.clone()),
        );
        let pull_through = MavenPullThrough::new(
            HttpUpstream::new(),
            PostgresRemoteMavenVersions::new(pool.clone()),
        );
        Self {
            name,
            access,
            trail,
            router,
            store,
            pool,
            pulled,
            pull_through,
        }
    }

    pub async fn send(
        &self,
        method: Method,
        uri: &str,
        headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Response {
        let mut request = Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let response = self
            .router
            .clone()
            .oneshot(request.body(Body::from(body)).expect("a request"))
            .await
            .expect("a response");
        let status = response.status();
        let headers = response.headers().clone();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("a body")
            .to_vec();
        Response {
            status,
            headers,
            body,
        }
    }

    /// Sends `body` as a stream, its length declared nowhere.
    pub async fn send_streamed(&self, method: Method, uri: &str, body: Vec<u8>) -> Response {
        let chunk = futures_util::stream::once(async move {
            Ok::<_, std::io::Error>(axum::body::Bytes::from(body))
        });
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::from_stream(chunk))
            .expect("a request");
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .expect("a response");
        let status = response.status();
        let headers = response.headers().clone();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("a body")
            .to_vec();
        Response {
            status,
            headers,
            body,
        }
    }

    /// How many bytes the upload at `location` has received, as its progress tells.
    pub async fn received_by(&self, location: &str) -> u64 {
        let progress = self.send(Method::GET, location, &[], Vec::new()).await;
        let range = progress
            .header("range")
            .expect("an upload's progress names its range");
        let last = range
            .rsplit('-')
            .next()
            .and_then(|end| end.parse::<u64>().ok());
        last.expect("a range ends at a byte") + 1
    }

    /// Starts an upload and returns where to send its bytes.
    pub async fn start_upload(&self) -> String {
        let uri = format!("/v2/{}/blobs/uploads/", self.name);
        let response = self.send(Method::POST, &uri, &[], Vec::new()).await;
        assert_eq!(response.status, StatusCode::ACCEPTED);
        response.header("location").expect("a location").to_owned()
    }

    /// Records that `repository` holds the config and layers `manifest` names, as uploading or
    /// mounting them there would.
    pub async fn holding_blobs_of(&self, repository: &str, manifest: &[u8]) {
        let document: serde_json::Value =
            serde_json::from_slice(manifest).expect("a manifest document");
        let named = document["config"]["digest"].as_str().into_iter().chain(
            document["layers"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|layer| layer["digest"].as_str()),
        );
        let repository: RepositoryName = repository.parse().expect("a valid repository name");
        for digest in named {
            let digest: Digest = digest.parse().expect("a valid digest");
            self.manifests()
                .hold(&repository, &digest)
                .await
                .expect("the holding is recorded");
        }
    }

    /// A blob uploaded into this registry's repository, written straight to the store.
    pub async fn stored_blob(&self, size: usize) -> (String, Vec<u8>) {
        let (digest, content) = blob(size);
        let parsed: Digest = digest.parse().expect("a valid digest");
        self.store
            .put(&parsed, content.as_slice())
            .await
            .expect("the blob is stored");
        self.manifests()
            .hold(&self.repository(), &parsed)
            .await
            .expect("the holding is recorded");
        (digest, content)
    }

    /// `content`, kept by this registry's store and by nothing else.
    pub async fn stored_blob_of(&self, content: &[u8]) {
        let hex: String = Sha256::digest(content)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let digest = format!("sha256:{hex}");
        self.store
            .put(&digest.parse().expect("a valid digest"), content)
            .await
            .expect("the blob is stored");
    }

    /// A blob pushed into this registry's repository in one request, as a client uploads it.
    pub async fn uploaded_blob(&self, size: usize) -> (String, Vec<u8>) {
        let (_, content) = blob(size);
        (self.uploaded_blob_of(&content).await, content)
    }

    /// The same, of this content; answers its digest.
    pub async fn uploaded_blob_of(&self, content: &[u8]) -> String {
        let digest = blob_digest(content);
        let uri = format!("/v2/{}/blobs/uploads/?digest={digest}", self.name);
        let response = self.send(Method::POST, &uri, &[], content.to_vec()).await;
        assert_eq!(response.status, StatusCode::CREATED);
        digest
    }

    /// How many times the outbox says the holdings of `digest` changed.
    pub async fn published_holdings_changes(&self, digest: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM outbox WHERE topic = $1 AND payload->>'digest' = $2",
        )
        .bind(vauban_registry::contract::HOLDINGS_CHANGED)
        .bind(digest)
        .fetch_one(&self.pool)
        .await
        .expect("the outbox is readable")
    }

    /// Bytes this registry's repository holds against its quota.
    pub async fn usage(&self) -> u64 {
        PostgresManifests::new(self.pool.clone())
            .usage(&self.repository())
            .await
            .expect("the usage answers")
    }

    pub async fn holds_blob(&self, digest: &str) -> bool {
        let parsed: Digest = digest.parse().expect("a valid digest");
        self.store.exists(&parsed).await.expect("the store answers")
    }

    /// A manifest over a config and a layer this registry holds, and its digest.
    pub async fn image_manifest(&self) -> (Vec<u8>, String) {
        let (config, _) = self.stored_blob(64).await;
        let (layer, _) = self.stored_blob(512).await;
        let manifest = image_manifest(&config, &[&layer]);
        let digest = blob_digest(&manifest);
        (manifest, digest)
    }

    /// How many blobs the store holds.
    pub fn stored_objects(&self) -> usize {
        self.store.held()
    }

    /// The `artefact.ingested` events recorded for a digest.
    pub async fn ingested(&self, digest: &str) -> Vec<serde_json::Value> {
        sqlx::query_scalar(
            "SELECT payload FROM outbox WHERE topic = 'artefact.ingested' AND payload->>'digest' = $1",
        )
        .bind(digest)
        .fetch_all(&self.pool)
        .await
        .expect("the outbox is readable")
    }

    /// Pushes a fresh manifest under `tag` and returns its bytes and digest.
    pub async fn pushed_manifest(&self, tag: &str) -> (Vec<u8>, String) {
        self.pushed_manifest_into(&self.name, tag).await
    }

    /// Pushes `index` under `tag`; what it lists is held already.
    pub async fn pushed_index(&self, tag: &str, index: &[u8]) {
        let uri = format!("/v2/{}/manifests/{tag}", self.name);
        let headers = [("content-type", OCI_INDEX)];
        let response = self.send(Method::PUT, &uri, &headers, index.to_vec()).await;
        assert_eq!(response.status, StatusCode::CREATED);
    }

    /// The same, into another repository this registry declares.
    /// Pushes an image manifest into `repository` as whoever `bearer` names.
    pub async fn pushed_manifest_as(
        &self,
        bearer: &str,
        repository: &str,
        tag: &str,
    ) -> (Response, String) {
        let (manifest, digest) = self.image_manifest().await;
        self.holding_blobs_of(repository, &manifest).await;
        let authorization = format!("Bearer {bearer}");
        let response = self
            .send(
                Method::PUT,
                &format!("/v2/{repository}/manifests/{tag}"),
                &[
                    ("content-type", OCI_MANIFEST),
                    ("authorization", &authorization),
                ],
                manifest,
            )
            .await;
        (response, digest)
    }

    pub async fn pushed_manifest_into(&self, repository: &str, tag: &str) -> (Vec<u8>, String) {
        let (manifest, digest) = self.image_manifest().await;
        self.holding_blobs_of(repository, &manifest).await;
        let uri = format!("/v2/{repository}/manifests/{tag}");
        let response = self
            .send(
                Method::PUT,
                &uri,
                &[("content-type", OCI_MANIFEST)],
                manifest.clone(),
            )
            .await;
        assert_eq!(response.status, StatusCode::CREATED);
        (manifest, digest)
    }

    /// Pushes a fresh manifest by its digest alone, as a platform is pushed before its index;
    /// returns its bytes and digest.
    pub async fn pushed_untagged_manifest(&self) -> (Vec<u8>, String) {
        let (manifest, digest) = self.image_manifest().await;
        self.holding_blobs_of(&self.name, &manifest).await;
        self.pushed_again(&digest, &manifest).await;
        (manifest, digest)
    }

    /// Pushes `manifest`, an image manifest whose blobs are held, under `reference`.
    pub async fn pushed_again(&self, reference: &str, manifest: &[u8]) {
        let uri = format!("/v2/{}/manifests/{reference}", self.name);
        let headers = [("content-type", OCI_MANIFEST)];
        let response = self
            .send(Method::PUT, &uri, &headers, manifest.to_vec())
            .await;
        assert_eq!(response.status, StatusCode::CREATED);
    }

    /// The tag list, with `query` appended as written.
    pub async fn tag_list(&self, query: &str) -> Response {
        let uri = format!("/v2/{}/tags/list{query}", self.name);
        self.send(Method::GET, &uri, &[], Vec::new()).await
    }

    /// The empty JSON object, stored as the blob artifact manifests use for their config.
    pub async fn empty_config(&self) -> String {
        let digest = blob_digest(b"{}");
        let parsed: Digest = digest.parse().expect("a valid digest");
        self.store
            .put(&parsed, b"{}".as_slice())
            .await
            .expect("the blob is stored");
        self.manifests()
            .hold(&self.repository(), &parsed)
            .await
            .expect("the holding is recorded");
        digest
    }

    /// Pushes a referrer to `subject` by digest and returns its bytes and digest.
    pub async fn pushed_referrer(
        &self,
        subject: &[u8],
        subject_digest: &str,
        artifact_type: &str,
    ) -> (Vec<u8>, String) {
        let config = self.empty_config().await;
        let referrer = referrer_manifest(subject, subject_digest, artifact_type, &config);
        let digest = blob_digest(&referrer);
        let uri = format!("/v2/{}/manifests/{digest}", self.name);
        let response = self
            .send(
                Method::PUT,
                &uri,
                &[("content-type", OCI_MANIFEST)],
                referrer.clone(),
            )
            .await;
        assert_eq!(response.status, StatusCode::CREATED);
        (referrer, digest)
    }

    /// The referrers of `subject`, with `query` appended as written.
    pub async fn referrers(&self, subject: &str, query: &str) -> Response {
        let uri = format!("/v2/{}/referrers/{subject}{query}", self.name);
        self.send(Method::GET, &uri, &[], Vec::new()).await
    }

    /// Attaches documents to this registry's artefacts, as another context does.
    pub fn attachment(&self) -> ReferrerAttachment<PostgresManifests, MemoryStore> {
        ReferrerAttachment::new(self.manifests(), self.store.clone())
    }

    /// The manifest `digest` names, pulled from this registry's repository.
    pub async fn pulled_manifest(&self, digest: &str) -> serde_json::Value {
        let uri = format!("/v2/{}/manifests/{digest}", self.name);
        let pulled = self.send(Method::GET, &uri, &[], Vec::new()).await;
        assert_eq!(pulled.status, StatusCode::OK);
        pulled.json()
    }

    /// Where each artefact is held, over the registry's database.
    pub fn placements(&self) -> PostgresPlacements {
        PostgresPlacements::new(self.pool.clone())
    }

    /// The manifests port over the registry's database.
    pub fn holdings(&self) -> PostgresArtefactHoldings {
        PostgresArtefactHoldings::new(self.pool.clone())
    }

    /// Publishes `published` into this registry's repository, as the holder of `bearer` or
    /// anonymously without one.
    pub async fn published(
        &self,
        bearer: Option<&str>,
        published: PublishedVersion,
    ) -> Result<(), PublishRefused> {
        self.published_into(&self.repository(), bearer, published)
            .await
    }

    /// The same, into `repository`.
    pub async fn published_into(
        &self,
        repository: &RepositoryName,
        bearer: Option<&str>,
        published: PublishedVersion,
    ) -> Result<(), PublishRefused> {
        let Asking::As(caller) = RepositoryAccess::caller(&self.access, bearer).await else {
            panic!("the bearer names a holder");
        };
        PackagePublication {
            repositories: PostgresRepositories::new(self.pool.clone()),
            access: self.access.clone(),
            store: self.store.clone(),
            versions: PostgresPackageVersions::new(self.pool.clone()),
            trail: self.trail.clone(),
        }
        .publish(&caller, repository, published)
        .await
    }

    /// The Maven deployment into this registry's repository, taking files up to `largest` bytes.
    fn maven(
        &self,
        largest: u64,
        withdrawal_window: time::Duration,
    ) -> MavenDeployment<PostgresRepositories, DecidedAccess, MemoryStore, PostgresMavenFiles> {
        MavenDeployment {
            repositories: PostgresRepositories::new(self.pool.clone()),
            access: self.access.clone(),
            uploads: self.store.clone(),
            files: PostgresMavenFiles::new(self.pool.clone()),
            largest,
            withdrawal_window,
        }
    }

    async fn deployer(&self, bearer: Option<&str>) -> vauban_identity_contract::Caller {
        let Asking::As(caller) = RepositoryAccess::caller(&self.access, bearer).await else {
            panic!("the bearer names a holder");
        };
        caller
    }

    /// Deploys `bytes` under `coordinates` into `repository`.
    pub async fn deployed_into(
        &self,
        repository: &str,
        coordinates: MavenCoordinates,
        bytes: &[u8],
    ) -> Result<Deployed, DeployRefused> {
        let caller = self.deployer(None).await;
        self.maven(u64::MAX, WITHDRAWAL_WINDOW)
            .deploy(
                &caller,
                &repository.parse().expect("a repository name"),
                coordinates,
                bytes,
            )
            .await
    }

    /// Deploys `bytes` under `coordinates`, taking files up to `largest` bytes.
    pub async fn deployed_at_most(
        &self,
        bearer: Option<&str>,
        coordinates: MavenCoordinates,
        bytes: &[u8],
        largest: u64,
    ) -> Result<Deployed, DeployRefused> {
        let caller = self.deployer(bearer).await;
        self.maven(largest, WITHDRAWAL_WINDOW)
            .deploy(&caller, &self.repository(), coordinates, bytes)
            .await
    }

    /// Deploys `bytes` under `coordinates`.
    pub async fn deployed(
        &self,
        bearer: Option<&str>,
        coordinates: MavenCoordinates,
        bytes: &[u8],
    ) -> Result<Deployed, DeployRefused> {
        self.deployed_at_most(bearer, coordinates, bytes, u64::MAX)
            .await
    }

    /// Checks `stated` as `coordinates`' checksum by `algorithm`.
    pub async fn verified(
        &self,
        bearer: Option<&str>,
        coordinates: &MavenCoordinates,
        algorithm: MavenChecksum,
        stated: Option<&str>,
    ) -> Result<(), ChecksumRefused> {
        self.verified_within(bearer, coordinates, algorithm, stated, WITHDRAWAL_WINDOW)
            .await
    }

    /// The same, a deploy's own checksum taken only within `window` of it.
    pub async fn verified_within(
        &self,
        bearer: Option<&str>,
        coordinates: &MavenCoordinates,
        algorithm: MavenChecksum,
        stated: Option<&str>,
        window: time::Duration,
    ) -> Result<(), ChecksumRefused> {
        let caller = self.deployer(bearer).await;
        self.maven(u64::MAX, window)
            .verify(&caller, &self.repository(), coordinates, algorithm, stated)
            .await
    }

    /// The download of Maven files from this registry's repository, judged by `enforcement`.
    fn maven_download_by<E: Enforcement>(
        &self,
        enforcement: E,
    ) -> MavenDownload<
        PostgresRepositories,
        DecidedAccess,
        PostgresMavenFiles,
        MemoryStore,
        E,
        HttpUpstream,
        PostgresRemoteMavenVersions,
        RecordingTrail,
    > {
        MavenDownload {
            repositories: PostgresRepositories::new(self.pool.clone()),
            access: self.access.clone(),
            files: PostgresMavenFiles::new(self.pool.clone()),
            store: self.store.clone(),
            enforcement,
            pull_through: self.pull_through.clone(),
            trail: self.trail.clone(),
        }
    }

    /// The Maven file `coordinates` names, downloaded from this registry's repository.
    pub async fn maven_downloaded(
        &self,
        bearer: Option<&str>,
        coordinates: &MavenCoordinates,
        enforcement: impl Enforcement,
    ) -> MavenDownloaded {
        self.maven_download(bearer, coordinates, enforcement)
            .await
            .expect("the Maven files answer")
    }

    /// As [`Registry::maven_downloaded`], however the download comes out.
    pub async fn maven_download(
        &self,
        bearer: Option<&str>,
        coordinates: &MavenCoordinates,
        enforcement: impl Enforcement,
    ) -> Result<MavenDownloaded, PackageReadingUnavailable> {
        let caller = self.deployer(bearer).await;
        self.maven_download_by(enforcement)
            .file(&caller, &self.repository(), coordinates)
            .await
    }

    /// The size of the Maven file `coordinates` names, as a HEAD tells it.
    pub async fn maven_size(
        &self,
        bearer: Option<&str>,
        coordinates: &MavenCoordinates,
        enforcement: impl Enforcement,
    ) -> Option<u64> {
        let caller = self.deployer(bearer).await;
        self.maven_download_by(enforcement)
            .head(&caller, &self.repository(), coordinates)
            .await
            .expect("the Maven files answer")
            .map(|kept| kept.size)
    }

    /// The checksum by `algorithm` of the Maven file `coordinates` names.
    pub async fn maven_checksum(
        &self,
        bearer: Option<&str>,
        coordinates: &MavenCoordinates,
        algorithm: MavenChecksum,
        enforcement: impl Enforcement,
    ) -> Option<String> {
        let caller = self.deployer(bearer).await;
        self.maven_download_by(enforcement)
            .checksum(&caller, &self.repository(), coordinates, algorithm)
            .await
            .expect("the Maven files answer")
    }

    /// The versions of `group`'s `artifact` in this registry's repository, as its metadata lists
    /// them.
    /// As [`Registry::maven_versions`], however the read comes out.
    pub async fn maven_versions_answer(
        &self,
        bearer: Option<&str>,
        group: &str,
        artifact: &str,
        enforcement: impl Enforcement,
    ) -> Result<Option<ArtifactVersions>, PackageReadingUnavailable> {
        let caller = self.deployer(bearer).await;
        self.maven_download_by(enforcement)
            .artifact_versions(&caller, &self.repository(), group, artifact)
            .await
    }

    pub async fn maven_versions(
        &self,
        bearer: Option<&str>,
        group: &str,
        artifact: &str,
        enforcement: impl Enforcement,
    ) -> Option<ArtifactVersions> {
        let caller = self.deployer(bearer).await;
        self.maven_download_by(enforcement)
            .artifact_versions(&caller, &self.repository(), group, artifact)
            .await
            .expect("the Maven files answer")
    }

    /// What the metadata of the snapshot `coordinates` names states of its builds in this
    /// registry's repository.
    pub async fn maven_snapshot_versions(
        &self,
        bearer: Option<&str>,
        coordinates: &MavenCoordinates,
        enforcement: impl Enforcement,
    ) -> Option<SnapshotVersions> {
        let caller = self.deployer(bearer).await;
        self.maven_download_by(enforcement)
            .snapshot_versions(
                &caller,
                &self.repository(),
                &coordinates.group,
                &coordinates.artifact,
                &coordinates.version,
            )
            .await
            .expect("the Maven files answer")
    }

    /// When the Maven file `coordinates` names was deployed into this registry's repository.
    pub async fn deployed_at(
        &self,
        coordinates: &MavenCoordinates,
    ) -> Option<time::OffsetDateTime> {
        PostgresMavenFiles::new(self.pool.clone())
            .kept(&self.repository(), coordinates)
            .await
            .expect("the Maven files are readable")
            .map(|kept| kept.deployed_at)
    }

    /// Withdraws the Maven file `coordinates` names as holding the bytes digested as `digest`.
    pub async fn withdrawn(&self, coordinates: &MavenCoordinates, digest: &str) {
        let digest: Digest = digest.parse().expect("a digest");
        PostgresMavenFiles::new(self.pool.clone())
            .withdraw(&self.repository(), coordinates, &digest)
            .await
            .expect("the Maven files are writable");
    }

    /// The checksums of the Maven file `coordinates` names, held in this registry's repository.
    pub async fn kept_file(&self, coordinates: &MavenCoordinates) -> Option<FileChecksums> {
        PostgresMavenFiles::new(self.pool.clone())
            .kept(&self.repository(), coordinates)
            .await
            .expect("the Maven files are readable")
            .map(|kept| kept.checksums)
    }

    /// The same, as if another publisher held the same version between this publication's first
    /// read and its own hold.
    pub async fn published_in_a_race(
        &self,
        bearer: Option<&str>,
        published: PublishedVersion,
    ) -> Result<(), PublishRefused> {
        let Asking::As(caller) = RepositoryAccess::caller(&self.access, bearer).await else {
            panic!("the bearer names a holder");
        };
        PackagePublication {
            repositories: PostgresRepositories::new(self.pool.clone()),
            access: self.access.clone(),
            store: self.store.clone(),
            versions: OvertakenVersions {
                kept: PostgresPackageVersions::new(self.pool.clone()),
                is_first_read: std::sync::atomic::AtomicBool::new(true),
            },
            trail: self.trail.clone(),
        }
        .publish(&caller, &self.repository(), published)
        .await
    }

    /// Every version of `package` this registry's repository holds, as the holder of `bearer`
    /// or anonymously without one may read them.
    pub async fn read_versions(&self, bearer: Option<&str>, package: &str) -> Vec<ListedVersion> {
        let Asking::As(caller) = RepositoryAccess::caller(&self.access, bearer).await else {
            panic!("the bearer names a holder");
        };
        self.reading()
            .versions(&caller, &self.repository(), package)
            .await
            .expect("the package versions answer")
    }

    /// The version each of `package`'s tags points at in this registry's repository, as the
    /// holder of `bearer` or anonymously without one may read them.
    pub async fn read_tags(
        &self,
        bearer: Option<&str>,
        package: &str,
    ) -> std::collections::BTreeMap<String, String> {
        let Asking::As(caller) = RepositoryAccess::caller(&self.access, bearer).await else {
            panic!("the bearer names a holder");
        };
        self.reading()
            .tags(&caller, &self.repository(), package)
            .await
            .expect("the tags answer")
    }

    pub fn reading(
        &self,
    ) -> PackageReading<
        PostgresRepositories,
        DecidedAccess,
        PostgresPackageVersions,
        HttpPackageUpstream,
        PostgresUpstreamPackuments,
    > {
        PackageReading {
            repositories: PostgresRepositories::new(self.pool.clone()),
            access: self.access.clone(),
            versions: PostgresPackageVersions::new(self.pool.clone()),
            pull_through: self.pull_through(),
        }
    }

    fn pull_through(&self) -> PackagePullThrough<HttpPackageUpstream, PostgresUpstreamPackuments> {
        PackagePullThrough {
            upstream: HttpPackageUpstream::new(),
            packuments: PostgresUpstreamPackuments::new(self.pool.clone()),
            refresh_after: std::time::Duration::from_secs(600),
            places: DownloadPlaces::new(8),
            document_places: DownloadPlaces::new(3),
        }
    }

    /// Reads `package`'s upstream document again for this registry's remote repository, as the
    /// worker does once a read asked it to.
    pub async fn refreshed_packument(&self, package: &str) {
        let repository = PostgresRepositories::new(self.pool.clone())
            .find(&self.repository())
            .await
            .expect("the repositories answer")
            .expect("a declared repository");
        self.pull_through()
            .refresh(
                &PostgresRepositories::new(self.pool.clone()),
                &PostgresPackageVersions::new(self.pool.clone()),
                &repository,
                package,
            )
            .await
            .expect("the refresh answers");
    }

    /// The tarball of `package` at `version`, downloaded from this registry's repository by the
    /// holder of `bearer` (anonymously without one), policy decided by `enforcement`.
    pub async fn downloaded(
        &self,
        bearer: Option<&str>,
        package: &str,
        version: &str,
        enforcement: impl Enforcement,
    ) -> Downloaded {
        self.download(bearer, package, version, enforcement)
            .await
            .expect("the package versions answer")
    }

    /// As [`Registry::downloaded`], anonymously and unenforced, and how many times every version
    /// a repository holds of a package was read on the way.
    pub async fn downloaded_counting_whole_reads(
        &self,
        package: &str,
        version: &str,
    ) -> (Downloaded, usize) {
        let Asking::As(caller) = RepositoryAccess::caller(&self.access, None).await else {
            panic!("anonymous callers are asking");
        };
        let whole_reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let versions = CountedVersions {
            kept: PostgresPackageVersions::new(self.pool.clone()),
            whole_reads: whole_reads.clone(),
        };
        let downloaded = PackageDownload {
            repositories: PostgresRepositories::new(self.pool.clone()),
            access: self.access.clone(),
            versions,
            store: self.store.clone(),
            enforcement: crate::npm_remote::Unenforced,
            pull_through: self.pull_through(),
            trail: self.trail.clone(),
        }
        .tarball(&caller, &self.repository(), package, version)
        .await
        .expect("the package versions answer");
        (
            downloaded,
            whole_reads.load(std::sync::atomic::Ordering::SeqCst),
        )
    }

    /// As [`Registry::downloaded`], however the download comes out.
    pub async fn download(
        &self,
        bearer: Option<&str>,
        package: &str,
        version: &str,
        enforcement: impl Enforcement,
    ) -> Result<Downloaded, PackageReadingUnavailable> {
        let Asking::As(caller) = RepositoryAccess::caller(&self.access, bearer).await else {
            panic!("the bearer names a holder");
        };
        PackageDownload {
            repositories: PostgresRepositories::new(self.pool.clone()),
            access: self.access.clone(),
            versions: PostgresPackageVersions::new(self.pool.clone()),
            store: self.store.clone(),
            enforcement,
            pull_through: self.pull_through(),
            trail: self.trail.clone(),
        }
        .tarball(&caller, &self.repository(), package, version)
        .await
    }

    /// The tarball of `package` at `version` as a HEAD of it tells it, asked by the holder of
    /// `bearer`, with `enforcement` in place.
    pub async fn headed(
        &self,
        bearer: Option<&str>,
        package: &str,
        version: &str,
        enforcement: impl Enforcement,
    ) -> Downloaded {
        let Asking::As(caller) = RepositoryAccess::caller(&self.access, bearer).await else {
            panic!("the bearer names a holder");
        };
        PackageDownload {
            repositories: PostgresRepositories::new(self.pool.clone()),
            access: self.access.clone(),
            versions: PostgresPackageVersions::new(self.pool.clone()),
            store: self.store.clone(),
            enforcement,
            pull_through: self.pull_through(),
            trail: self.trail.clone(),
        }
        .head(&caller, &self.repository(), package, version)
        .await
        .expect("the package versions answer")
    }

    /// The package tagging of this registry's repository, accounted to its trail.
    pub fn tagging(
        &self,
    ) -> PackageTagging<PostgresRepositories, DecidedAccess, PostgresPackageVersions, RecordingTrail>
    {
        PackageTagging {
            repositories: PostgresRepositories::new(self.pool.clone()),
            access: self.access.clone(),
            versions: PostgresPackageVersions::new(self.pool.clone()),
            trail: self.trail.clone(),
        }
    }

    pub fn deprecation(
        &self,
    ) -> PackageDeprecation<
        PostgresRepositories,
        DecidedAccess,
        PostgresPackageVersions,
        RecordingTrail,
    > {
        PackageDeprecation {
            repositories: PostgresRepositories::new(self.pool.clone()),
            access: self.access.clone(),
            versions: PostgresPackageVersions::new(self.pool.clone()),
            trail: self.trail.clone(),
        }
    }

    /// Who the holder of `bearer` is, anonymous without one.
    pub async fn caller(&self, bearer: Option<&str>) -> Caller {
        let Asking::As(caller) = RepositoryAccess::caller(&self.access, bearer).await else {
            panic!("the bearer names a holder");
        };
        caller
    }

    /// This registry's repository, enforcing policy on every pull from now on.
    pub async fn enforcing_policy(&self) {
        sqlx::query("UPDATE repository SET is_enforcement_enabled = true WHERE name = $1")
            .bind(&self.name)
            .execute(&self.pool)
            .await
            .expect("the repository enforces policy");
    }

    /// The database this registry keeps its records in.
    pub fn pool(&self) -> PgPool {
        self.pool.clone()
    }

    /// What this registry's repository keeps of `package` at `version`.
    pub async fn kept_version(&self, package: &str, version: &str) -> Option<KeptVersion> {
        PostgresPackageVersions::new(self.pool.clone())
            .kept(&self.repository(), package, version)
            .await
            .expect("the package versions answer")
    }

    /// The tarball this registry's store holds under `digest`.
    pub async fn stored(&self, digest: &Digest) -> Option<Vec<u8>> {
        let mut blob = self.store.get(digest).await.expect("the store answers")?;
        let mut content = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut blob.content, &mut content)
            .await
            .expect("the blob reads");
        Some(content)
    }

    /// The fetches a promotion out of this registry's repository asks for.
    pub fn fetches(&self) -> impl MissingManifests + use<> {
        self.remote_fetches()
    }

    /// The same, as `work` asks an upstream again with them.
    pub fn remote_fetches(
        &self,
    ) -> RemoteFetches<PostgresRepositories, PostgresManifests, MemoryStore> {
        RemoteFetches::new(
            PostgresRepositories::new(self.pool.clone()),
            PostgresManifests::new(self.pool.clone()),
            self.store.clone(),
            downloads(),
        )
    }

    pub fn documents(&self) -> StoredJsonDocuments<MemoryStore> {
        StoredJsonDocuments(self.store.clone())
    }

    pub fn manifests(&self) -> PostgresManifests {
        PostgresManifests::new(self.pool.clone())
    }

    pub fn repository(&self) -> RepositoryName {
        self.name.parse().expect("a valid repository name")
    }

    /// Pushes a manifest over `layer` and a fresh config under `tag`; returns its bytes and digest.
    pub async fn pushed_manifest_over(&self, layer: &str, tag: &str) -> (Vec<u8>, String) {
        let (config, _) = self.stored_blob(64).await;
        let manifest = image_manifest(&config, &[layer]);
        let digest = blob_digest(&manifest);
        let uri = format!("/v2/{}/manifests/{tag}", self.name);
        let response = self
            .send(
                Method::PUT,
                &uri,
                &[("content-type", OCI_MANIFEST)],
                manifest.clone(),
            )
            .await;
        assert_eq!(response.status, StatusCode::CREATED);
        (manifest, digest)
    }

    /// Pushes an image of `layers` layers under `tag`, and returns its digest and its layers'.
    pub async fn pushed_image_of(&self, layers: usize, tag: &str) -> (String, Vec<String>) {
        let mut stored = Vec::new();
        for _ in 0..layers {
            stored.push(self.stored_blob(64).await.0);
        }
        let (config, _) = self.stored_blob(64).await;
        let listed: Vec<&str> = stored.iter().map(String::as_str).collect();
        let manifest = image_manifest(&config, &listed);
        let digest = blob_digest(&manifest);
        let uri = format!("/v2/{}/manifests/{tag}", self.name);
        let headers = [("content-type", OCI_MANIFEST)];
        let response = self.send(Method::PUT, &uri, &headers, manifest).await;
        assert_eq!(response.status, StatusCode::CREATED);
        (digest, stored)
    }

    /// Takes the blob out of this registry's store, whoever still lists it.
    pub async fn lost_blob(&self, digest: &str) {
        let digest = digest.parse().expect("a digest");
        self.store.delete(&digest).await.expect("the blob is lost");
    }

    pub async fn deleted_manifest(&self, digest: &str) {
        let uri = format!("/v2/{}/manifests/{digest}", self.name);
        let response = self.send(Method::DELETE, &uri, &[], Vec::new()).await;
        assert_eq!(response.status, StatusCode::ACCEPTED);
    }

    pub async fn reference_count(&self, digest: &str) -> Option<i64> {
        sqlx::query_scalar("SELECT reference_count FROM blob WHERE digest = $1")
            .bind(digest)
            .fetch_optional(&self.pool)
            .await
            .expect("the blob table is readable")
    }

    pub async fn is_unreferenced(&self, digest: &str) -> bool {
        sqlx::query_scalar("SELECT unreferenced_since IS NOT NULL FROM blob WHERE digest = $1")
            .bind(digest)
            .fetch_one(&self.pool)
            .await
            .expect("the blob is recorded")
    }

    pub async fn mark_being_collected(&self, digest: &str) {
        sqlx::query("UPDATE blob SET is_deleting = true WHERE digest = $1")
            .bind(digest)
            .execute(&self.pool)
            .await
            .expect("the blob is recorded");
    }

    /// Serves this registry on a local port, as an upstream.
    pub async fn serve(&self) -> Served {
        serve(self.router.clone()).await
    }

    /// Serves this registry, able to hold back whoever asks for the manifest under `digest`.
    pub async fn serve_holding_back(&self, digest: &str) -> (Served, HeldBack) {
        let path = format!("/manifests/{digest}");
        self.serve_holding(move |asked| asked.ends_with(&path))
            .await
    }

    /// The same, holding back whoever asks for a blob.
    pub async fn serve_holding_blobs_back(&self) -> (Served, HeldBack) {
        self.serve_holding(|asked| asked.contains("/blobs/")).await
    }

    async fn serve_holding(
        &self,
        is_held: impl Fn(&str) -> bool + Clone + Send + Sync + 'static,
    ) -> (Served, HeldBack) {
        let held = HeldBack::default();
        let holding = held.clone();
        let gate = axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let holding = holding.clone();
                let is_held = is_held(request.uri().path());
                async move {
                    if is_held {
                        holding.wait().await;
                    }
                    next.run(request).await
                }
            },
        );
        (serve(self.router.clone().layer(gate)).await, held)
    }

    /// Serves this registry, sending each blob byte by byte, `pause` apart, until `cut` bytes of it
    /// are sent; past that it sends nothing more and leaves the connection open.
    pub async fn serve_blobs_slowly(&self, pause: std::time::Duration, cut: usize) -> Served {
        let gate = axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| async move {
                let is_blob = request.uri().path().contains("/blobs/");
                let answer = next.run(request).await;
                if !is_blob {
                    return answer;
                }
                let (head, body) = answer.into_parts();
                let content = axum::body::to_bytes(body, usize::MAX).await;
                let content = content.expect("a blob is read back");
                axum::response::Response::from_parts(head, sent_slowly(content, pause, cut))
            },
        );
        serve(self.router.clone().layer(gate)).await
    }

    /// Serves this registry behind a Docker-style token service that wants `user` and `password`.
    pub async fn serve_behind_bearer_auth(&self, user: &str, password: &str) -> Served {
        let expected = format!("Basic {}", base64(&format!("{user}:{password}")));
        let gate = axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let expected = expected.clone();
                async move { bearer_gate(request, next, &expected).await }
            },
        );
        serve(self.router.clone().layer(gate)).await
    }

    /// Serves this registry behind the token service `tokens`, on a host of its own.
    pub async fn serve_behind_token_service(&self, tokens: &TokenService) -> Served {
        let realm = format!("http://{}/token", tokens.host());
        let gate = axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let realm = realm.clone();
                async move { realm_gate(request, next, &realm).await }
            },
        );
        serve(self.router.clone().layer(gate)).await
    }

    /// Serves this registry behind a token service whose answer, granting the token, runs
    /// `size` bytes long.
    pub async fn serve_behind_a_token_answer_of(&self, size: usize) -> Served {
        let answer =
            serde_json::json!({ "token": "granted", "padding": "x".repeat(size) }).to_string();
        let gate = axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let answer = answer.clone();
                async move {
                    if request.uri().path() == "/token" {
                        return ([("content-type", "application/json")], answer).into_response();
                    }
                    let host = request
                        .headers()
                        .get("host")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or_default()
                        .to_owned();
                    let is_granted = request
                        .headers()
                        .get("authorization")
                        .is_some_and(|value| value == "Bearer granted");
                    if !is_granted {
                        let challenge = format!("Bearer realm=\"http://{host}/token\"");
                        return (StatusCode::UNAUTHORIZED, [("www-authenticate", challenge)])
                            .into_response();
                    }
                    let mut request = request;
                    request.headers_mut().remove("authorization");
                    next.run(request).await
                }
            },
        );
        serve(self.router.clone().layer(gate)).await
    }

    /// Serves a registry that answers every request with `status`, and `retry_after` if any.
    pub async fn serve_answering(&self, status: StatusCode, retry_after: Option<&str>) -> Served {
        let retry_after = retry_after.map(str::to_owned);
        let answering = Router::new().fallback(move || {
            let retry_after = retry_after.clone();
            async move {
                let mut response = status.into_response();
                if let Some(retry_after) = retry_after {
                    response
                        .headers_mut()
                        .insert("retry-after", retry_after.parse().expect("a header value"));
                }
                response
            }
        });
        serve(answering).await
    }

    /// Serves a registry that answers every request with 429 and `retry_after`.
    pub async fn serve_rate_limited(&self, retry_after: &str) -> Served {
        let retry_after = retry_after.to_owned();
        let limited = Router::new().fallback(move || {
            let retry_after = retry_after.clone();
            async move {
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    [("retry-after", retry_after)],
                )
                    .into_response()
            }
        });
        serve(limited).await
    }

    /// Serves this registry, answering `status` to every path `is_refused` picks.
    pub async fn serve_refusing(
        &self,
        status: StatusCode,
        is_refused: impl Fn(&str) -> bool + Clone + Send + Sync + 'static,
    ) -> Served {
        let gate = axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let is_refused = is_refused(request.uri().path());
                async move {
                    if is_refused {
                        return status.into_response();
                    }
                    next.run(request).await
                }
            },
        );
        serve(self.router.clone().layer(gate)).await
    }

    /// Serves this registry, naming no digest when a manifest is asked for by HEAD.
    pub async fn serve_naming_no_digest_on_head(&self) -> Served {
        let gate = axum::middleware::from_fn(
            |request: axum::extract::Request, next: axum::middleware::Next| async move {
                let is_head = request.method() == Method::HEAD;
                let mut response = next.run(request).await;
                if is_head {
                    response.headers_mut().remove("docker-content-digest");
                }
                response
            },
        );
        serve(self.router.clone().layer(gate)).await
    }

    /// Serves this registry, giving other bytes than its own for the manifest under `digest`.
    pub async fn serve_other_bytes_under(&self, digest: &str) -> Served {
        let path = format!("/manifests/{digest}");
        let gate = axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let is_replaced = request.uri().path().ends_with(&path);
                async move {
                    if is_replaced {
                        return ([("content-type", OCI_MANIFEST)], "{}").into_response();
                    }
                    next.run(request).await
                }
            },
        );
        serve(self.router.clone().layer(gate)).await
    }

    /// A manifest by tag or digest, read through this registry's repository.
    pub async fn manifest(&self, reference: &str) -> Response {
        let uri = format!("/v2/{}/manifests/{reference}", self.name);
        self.send(Method::GET, &uri, &[], Vec::new()).await
    }

    /// A manifest by tag or digest, read through an image below this registry's repository.
    pub async fn manifest_below(&self, path: &str, reference: &str) -> Response {
        let uri = format!("/v2/{}/{path}/manifests/{reference}", self.name);
        self.send(Method::GET, &uri, &[], Vec::new()).await
    }

    /// Retires this registry's repository, as a start whose declaration no longer names it.
    pub async fn retire(&self) {
        self.retire_repository(&self.name).await;
    }

    /// Retires the repository named, as a start whose declaration no longer names it.
    pub async fn retire_repository(&self, name: &str) {
        PostgresRepositories::new(self.pool.clone())
            .retire(&name.parse().expect("a repository name"))
            .await
            .expect("the repository is retired");
    }

    /// Returns this registry's repository to service, as a start whose declaration names it again.
    pub async fn unretire(&self) {
        PostgresRepositories::new(self.pool.clone())
            .unretire(&self.repository())
            .await
            .expect("the repository is back in service");
    }

    /// Applies every repository's retention rules, accounting to this registry's trail.
    pub async fn apply_retention(&self) {
        apply_retention(
            &PostgresRepositories::new(self.pool.clone()),
            &PostgresManifests::new(self.pool.clone()),
            &self.trail,
            std::time::Duration::from_secs(24 * 60 * 60),
        )
        .await
        .expect("retention applies");
    }

    /// Cancels the uploads left idle past the day, as maintain does; answers the ones cancelled.
    pub async fn expire_idle_uploads(&self) -> Vec<UploadId> {
        self.sweep_idle_uploads(&*self.store).await.cancelled
    }

    /// One sweep of idle uploads over `uploads`, as maintain makes it.
    pub async fn sweep_idle_uploads(&self, uploads: &impl BlobUploads) -> IdleSweep {
        expire_idle_uploads(&PostgresManifests::new(self.pool.clone()), uploads)
            .await
            .expect("the upload sessions are readable")
    }

    /// This registry's store, refusing to cancel the upload at `location`.
    pub fn refusing_to_cancel(&self, location: &str) -> RefusingToCancel {
        RefusingToCancel {
            store: self.store.clone(),
            refused: upload_at(location),
        }
    }

    /// Makes the upload at `location` look last appended to `hours` ago.
    pub async fn leave_idle(&self, location: &str, hours: i32) {
        sqlx::query(
            "UPDATE upload_session SET touched_at = now() - make_interval(hours => $2)
             WHERE upload_id = $1",
        )
        .bind(upload_at(location).as_uuid())
        .bind(hours)
        .execute(&self.pool)
        .await
        .expect("the upload session is recorded");
    }

    /// Whether the store still holds the upload at `location`.
    pub async fn stores_upload(&self, location: &str) -> bool {
        self.store.received(upload_at(location)).await.is_ok()
    }

    /// Removes the upload at `location` from the store, its record left as it was.
    pub async fn lose_stored_parts(&self, location: &str) {
        self.store
            .cancel(upload_at(location))
            .await
            .expect("the store holds the upload");
    }

    /// Makes the last ask of an upstream about `digest` that many `minutes` older.
    pub async fn asked_earlier(&self, digest: &str, minutes: i32) {
        sqlx::query(
            "UPDATE attachments_asked_again SET asked_at = asked_at - make_interval(mins => $2)
              WHERE artefact_id = (SELECT id FROM artefact WHERE digest = $1)",
        )
        .bind(digest)
        .bind(minutes)
        .execute(&self.pool)
        .await
        .expect("the ask is dated earlier");
    }

    /// Makes a manifest of this registry's repository look pushed `days` ago.
    pub async fn backdate(&self, digest: &str, days: i32) {
        self.backdate_in(&self.name, digest, days).await;
    }

    /// The same, in the repository named.
    pub async fn backdate_in(&self, repository: &str, digest: &str, days: i32) {
        sqlx::query(
            "UPDATE manifest SET pushed_at = now() - make_interval(days => $3)
             FROM repository, artefact
             WHERE manifest.repository_id = repository.id AND manifest.artefact_id = artefact.id
               AND repository.name = $1 AND artefact.digest = $2",
        )
        .bind(repository)
        .bind(digest)
        .bind(days)
        .execute(&self.pool)
        .await
        .expect("the manifest is backdated");
    }

    /// What this registry accounted for so far, oldest first.
    pub fn trail(&self) -> RecordingTrail {
        self.trail.clone()
    }

    pub fn accounted(&self) -> Vec<Accounted> {
        self.trail.0.lock().expect("an unpoisoned trail").clone()
    }

    /// Who each accounted request acted as, in order.
    pub fn accounted_actors(&self) -> Vec<Caller> {
        self.trail.actors()
    }

    /// The members a virtual repository resolved `requested` to when it served `digest`.
    pub async fn resolutions(&self, requested: &str, digest: &str) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT source FROM virtual_resolution WHERE requested = $1 AND digest = $2",
        )
        .bind(requested)
        .bind(digest)
        .fetch_all(&self.pool)
        .await
        .expect("the resolutions are readable")
    }

    /// The (cached, upstream) digests recorded for `tag`, waiting for the background check to record one.
    /// The manifests held as pulled and not yet flushed, as (repository, digest), sorted.
    pub fn pulled(&self) -> Vec<(String, String)> {
        let held = self.pulled.drain();
        let mut pulled: Vec<_> = held
            .iter()
            .map(|(repository, digest)| (repository.to_string(), digest.to_string()))
            .collect();
        for (repository, digest) in held {
            self.pulled.record(repository, digest);
        }
        pulled.sort();
        pulled
    }

    pub async fn flush_pulls(&self) {
        flush_pulls(&self.pulled, &PostgresPullLog::new(self.pool.clone()))
            .await
            .expect("the pulls are written");
    }

    /// Runs the flusher with a period no test outlasts, and stops it at once.
    pub async fn keep_flushing_until_stopped(&self) {
        keep_flushing(
            &self.pulled,
            &PostgresPullLog::new(self.pool.clone()),
            std::time::Duration::from_secs(3600),
            std::future::ready(()),
        )
        .await;
    }

    pub fn activity(&self) -> PostgresPullLog {
        PostgresPullLog::new(self.pool.clone())
    }

    /// When the database last recorded the manifest pulled from `repository`.
    pub async fn last_pulled(
        &self,
        repository: &str,
        digest: &str,
    ) -> Option<time::OffsetDateTime> {
        sqlx::query_scalar(
            "SELECT manifest.last_pulled_at FROM manifest
             JOIN repository ON repository.id = manifest.repository_id
             JOIN artefact ON artefact.id = manifest.artefact_id
             WHERE repository.name = $1 AND artefact.digest = $2",
        )
        .bind(repository)
        .bind(digest)
        .fetch_one(&self.pool)
        .await
        .expect("the manifest is held")
    }

    /// Whether this remote has recorded its upstream reached, and failed.
    pub async fn upstream_recorded(&self) -> (bool, bool) {
        sqlx::query_as(
            "SELECT upstream_reached_at IS NOT NULL, upstream_failed_at IS NOT NULL
             FROM repository WHERE name = $1",
        )
        .bind(&self.name)
        .fetch_one(&self.pool)
        .await
        .expect("the repository is readable")
    }

    pub async fn divergences_eventually(&self, tag: &str) -> Vec<(String, String)> {
        for _ in 0..50 {
            let recorded: Vec<(String, String)> = sqlx::query_as(
                "SELECT cached.digest, divergence.upstream_digest
                 FROM upstream_divergence divergence
                 JOIN repository ON repository.id = divergence.repository_id
                 JOIN artefact cached ON cached.id = divergence.cached_artefact_id
                 WHERE repository.name = $1 AND divergence.tag = $2",
            )
            .bind(&self.name)
            .bind(tag)
            .fetch_all(&self.pool)
            .await
            .expect("the divergences are readable");
            if !recorded.is_empty() {
                return recorded;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        Vec::new()
    }
}

/// The upload a location such as `/v2/<name>/blobs/uploads/<id>` names.
pub fn upload_at(location: &str) -> UploadId {
    location
        .rsplit('/')
        .next()
        .and_then(|id| id.parse().ok())
        .expect("a location naming an upload")
}

/// Package versions whose first read answers what was kept before another publisher overtook it.
struct OvertakenVersions {
    kept: PostgresPackageVersions,
    is_first_read: std::sync::atomic::AtomicBool,
}

impl PackageVersions for OvertakenVersions {
    async fn is_held_in_any(
        &self,
        repositories: &[RepositoryName],
        package: &str,
    ) -> Result<bool, PackageVersionsError> {
        self.kept.is_held_in_any(repositories, package).await
    }

    async fn hold(&self, version: &HeldVersion) -> Result<(), PackageVersionsError> {
        self.kept.hold(version).await
    }

    async fn kept(
        &self,
        repository: &RepositoryName,
        package: &str,
        version: &str,
    ) -> Result<Option<KeptVersion>, PackageVersionsError> {
        if self
            .is_first_read
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Ok(None);
        }
        self.kept.kept(repository, package, version).await
    }

    async fn of(
        &self,
        repository: &RepositoryName,
        package: &str,
    ) -> Result<Vec<KeptVersion>, PackageVersionsError> {
        self.kept.of(repository, package).await
    }

    async fn tags(
        &self,
        repository: &RepositoryName,
        package: &str,
    ) -> Result<std::collections::BTreeMap<String, String>, PackageVersionsError> {
        self.kept.tags(repository, package).await
    }

    async fn set_tag(
        &self,
        repository: &RepositoryName,
        package: &str,
        tag: &str,
        version: &str,
    ) -> Result<(), PackageVersionsError> {
        self.kept.set_tag(repository, package, tag, version).await
    }

    async fn deprecate(
        &self,
        repository: &RepositoryName,
        package: &str,
        version: &str,
        message: Option<&str>,
    ) -> Result<Option<Digest>, PackageVersionsError> {
        self.kept
            .deprecate(repository, package, version, message)
            .await
    }

    async fn remove_tag(
        &self,
        repository: &RepositoryName,
        package: &str,
        tag: &str,
    ) -> Result<Option<Digest>, PackageVersionsError> {
        self.kept.remove_tag(repository, package, tag).await
    }

    async fn tarballs_never_ingested_again(
        &self,
        published_before: time::OffsetDateTime,
        skipped: u64,
        limit: u64,
    ) -> Result<Vec<ArtefactIngested>, PackageVersionsError> {
        self.kept
            .tarballs_never_ingested_again(published_before, skipped, limit)
            .await
    }

    async fn publish_held_as(
        &self,
        limit: u64,
        due: time::OffsetDateTime,
    ) -> Result<u64, PackageVersionsError> {
        self.kept.publish_held_as(limit, due).await
    }

    async fn ingest_again(&self, ingested: &ArtefactIngested) -> Result<(), PackageVersionsError> {
        self.kept.ingest_again(ingested).await
    }
}

/// Package versions that count how often every version a repository holds of a package is read.
pub struct CountedVersions {
    kept: PostgresPackageVersions,
    whole_reads: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl PackageVersions for CountedVersions {
    async fn is_held_in_any(
        &self,
        repositories: &[RepositoryName],
        package: &str,
    ) -> Result<bool, PackageVersionsError> {
        self.kept.is_held_in_any(repositories, package).await
    }

    async fn hold(&self, version: &HeldVersion) -> Result<(), PackageVersionsError> {
        self.kept.hold(version).await
    }

    async fn kept(
        &self,
        repository: &RepositoryName,
        package: &str,
        version: &str,
    ) -> Result<Option<KeptVersion>, PackageVersionsError> {
        self.kept.kept(repository, package, version).await
    }

    async fn of(
        &self,
        repository: &RepositoryName,
        package: &str,
    ) -> Result<Vec<KeptVersion>, PackageVersionsError> {
        self.whole_reads
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.kept.of(repository, package).await
    }

    async fn tags(
        &self,
        repository: &RepositoryName,
        package: &str,
    ) -> Result<std::collections::BTreeMap<String, String>, PackageVersionsError> {
        self.kept.tags(repository, package).await
    }

    async fn set_tag(
        &self,
        repository: &RepositoryName,
        package: &str,
        tag: &str,
        version: &str,
    ) -> Result<(), PackageVersionsError> {
        self.kept.set_tag(repository, package, tag, version).await
    }

    async fn deprecate(
        &self,
        repository: &RepositoryName,
        package: &str,
        version: &str,
        message: Option<&str>,
    ) -> Result<Option<Digest>, PackageVersionsError> {
        self.kept
            .deprecate(repository, package, version, message)
            .await
    }

    async fn remove_tag(
        &self,
        repository: &RepositoryName,
        package: &str,
        tag: &str,
    ) -> Result<Option<Digest>, PackageVersionsError> {
        self.kept.remove_tag(repository, package, tag).await
    }

    async fn tarballs_never_ingested_again(
        &self,
        published_before: time::OffsetDateTime,
        skipped: u64,
        limit: u64,
    ) -> Result<Vec<ArtefactIngested>, PackageVersionsError> {
        self.kept
            .tarballs_never_ingested_again(published_before, skipped, limit)
            .await
    }

    async fn publish_held_as(
        &self,
        limit: u64,
        due: time::OffsetDateTime,
    ) -> Result<u64, PackageVersionsError> {
        self.kept.publish_held_as(limit, due).await
    }

    async fn ingest_again(&self, ingested: &ArtefactIngested) -> Result<(), PackageVersionsError> {
        self.kept.ingest_again(ingested).await
    }
}

/// An upload store whose cancelling of one upload fails as an unavailable store does.
pub struct RefusingToCancel {
    store: std::sync::Arc<MemoryStore>,
    refused: UploadId,
}

impl BlobUploads for RefusingToCancel {
    async fn start(&self) -> Result<UploadId, UploadError> {
        self.store.start().await
    }

    async fn append(
        &self,
        upload: UploadId,
        offset: u64,
        content: impl tokio::io::AsyncRead + Unpin + Send,
    ) -> Result<u64, UploadError> {
        self.store.append(upload, offset, content).await
    }

    async fn received(&self, upload: UploadId) -> Result<u64, UploadError> {
        self.store.received(upload).await
    }

    async fn finish(&self, upload: UploadId, digest: &Digest) -> Result<Stored, UploadError> {
        self.store.finish(upload, digest).await
    }

    async fn cancel(&self, upload: UploadId) -> Result<(), UploadError> {
        if upload == self.refused {
            return Err(UploadError::Store(BlobStoreError::Unavailable(
                "the store refuses to cancel this upload".into(),
            )));
        }
        self.store.cancel(upload).await
    }
}
