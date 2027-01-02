//! A remote Maven repository pulls a file through from its upstream on its first download: read
//! as it streams, checked against the strongest checksum its upstream offers, and held.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use sha1::Sha1;
use sha2::{Digest as _, Sha512};
use tokio::io::AsyncReadExt;

use crate::npm_remote::Unenforced;
use crate::oci::Registry;
use vauban_registry::application::port::{ArtefactQuery, Placements};
use vauban_registry::application::{MavenDownloaded, PackageReadingUnavailable};
use vauban_registry::domain::MavenCoordinates;

const JAR_PATH: &str = "/maven2/com/acme/app/1.0/app-1.0.jar";

/// What the fake upstream was asked: each path, and whether it came signed in.
type Asked = Arc<Mutex<Vec<(String, bool)>>>;

#[derive(Clone)]
pub(crate) struct Upstream {
    pub(crate) origin: String,
    asked: Asked,
    /// What it serves at each path.
    served: Arc<Mutex<HashMap<String, Response<Vec<u8>>>>>,
    /// The `user:password` it asks to sign in with, if any.
    sign_in: Option<&'static str>,
    /// How long it takes to answer at each path it is slow at.
    delays: Arc<Mutex<HashMap<String, std::time::Duration>>>,
    /// Whether it answers every request with a server error.
    is_failing: Arc<std::sync::atomic::AtomicBool>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn sha1_of(bytes: &[u8]) -> String {
    hex(&Sha1::digest(bytes))
}

fn sha512_of(bytes: &[u8]) -> String {
    hex(&Sha512::digest(bytes))
}

/// A jar's bytes, of this spec's own, so no other spec holds its blob.
pub(crate) fn jar_bytes() -> Vec<u8> {
    format!("a jar {}", uuid::Uuid::now_v7()).into_bytes()
}

fn jar() -> MavenCoordinates {
    MavenCoordinates {
        group: "com.acme".to_owned(),
        artifact: "app".to_owned(),
        version: "1.0".to_owned(),
        classifier: None,
        extension: "jar".to_owned(),
    }
}

pub(crate) fn ok(body: impl Into<Vec<u8>>) -> Response<Vec<u8>> {
    Response::new(body.into())
}

fn redirect_to(location: &str) -> Response<Vec<u8>> {
    let mut response = Response::new(Vec::new());
    *response.status_mut() = StatusCode::TEMPORARY_REDIRECT;
    response.headers_mut().insert(
        header::LOCATION,
        location.parse().expect("a location header"),
    );
    response
}

impl Upstream {
    /// Answers every request from now on with a server error.
    pub(crate) fn fail(&self) {
        self.is_failing
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Takes `delay` to answer at `path`.
    pub(crate) fn slow_at(&self, path: &str, delay: std::time::Duration) {
        self.delays
            .lock()
            .expect("the record is not poisoned")
            .insert(path.to_owned(), delay);
    }

    pub(crate) fn serve(&self, path: &str, response: Response<Vec<u8>>) {
        self.served
            .lock()
            .expect("the record is not poisoned")
            .insert(path.to_owned(), response);
    }

    /// Serves `bytes` as the jar, with the checksums named beside it.
    pub(crate) fn serve_jar(&self, bytes: &[u8], checksums: &[(&str, String)]) {
        self.serve(JAR_PATH, ok(bytes));
        for (extension, checksum) in checksums {
            self.serve(&format!("{JAR_PATH}.{extension}"), ok(checksum.clone()));
        }
    }

    pub(crate) fn asked(&self) -> Vec<String> {
        self.asked_signed_in()
            .into_iter()
            .map(|(path, _)| path)
            .collect()
    }

    fn asked_signed_in(&self) -> Vec<(String, bool)> {
        self.asked
            .lock()
            .expect("the record is not poisoned")
            .clone()
    }

    fn asked_for_the_jar(&self) -> usize {
        self.asked().iter().filter(|path| *path == JAR_PATH).count()
    }
}

async fn answer(State(upstream): State<Upstream>, request: Request) -> Response {
    let path = request.uri().path().to_owned();
    let authorization = request.headers().get(header::AUTHORIZATION).cloned();
    upstream
        .asked
        .lock()
        .expect("the record is not poisoned")
        .push((path.clone(), authorization.is_some()));
    let delay = upstream
        .delays
        .lock()
        .expect("the record is not poisoned")
        .get(&path)
        .copied();
    if let Some(delay) = delay {
        tokio::time::sleep(delay).await;
    }
    if upstream
        .is_failing
        .load(std::sync::atomic::Ordering::SeqCst)
    {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    if let Some(user_and_password) = upstream.sign_in {
        use base64::Engine;
        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(user_and_password)
        );
        if authorization.is_none_or(|given| given != expected.as_str()) {
            return (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, "Basic realm=\"maven\"")],
            )
                .into_response();
        }
    }
    let served = upstream
        .served
        .lock()
        .expect("the record is not poisoned")
        .get(&path)
        .map(|response| {
            let mut copy = Response::new(response.body().clone());
            *copy.status_mut() = response.status();
            *copy.headers_mut() = response.headers().clone();
            copy
        });
    match served {
        Some(response) => response.map(axum::body::Body::from),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// An upstream that takes a while over the jar, so downloads asked at once overlap.
async fn an_upstream_answering_slowly() -> Upstream {
    let upstream = an_upstream().await;
    upstream.slow_at(JAR_PATH, std::time::Duration::from_millis(300));
    upstream
}

async fn an_upstream_signing_in(sign_in: Option<&'static str>) -> Upstream {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a local port");
    let upstream = Upstream {
        origin: format!("http://{}", listener.local_addr().expect("a bound address")),
        asked: Arc::default(),
        served: Arc::default(),
        sign_in,
        delays: Arc::default(),
        is_failing: Arc::default(),
    };
    let router = Router::new().fallback(answer).with_state(upstream.clone());
    tokio::spawn(async move { axum::serve(listener, router).await });
    upstream
}

pub(crate) async fn an_upstream() -> Upstream {
    an_upstream_signing_in(None).await
}

fn declaration(upstream: &Upstream) -> String {
    let name = format!("central/{}", uuid::Uuid::now_v7().simple());
    format!("{name}={}/maven2;ecosystem=maven", upstream.origin)
}

/// A registry declaring one remote Maven repository that pulls through from `upstream`.
pub(crate) async fn mirroring(upstream: &Upstream) -> Registry {
    Registry::declaring_all(&[declaration(upstream)]).await
}

pub(crate) async fn downloaded(
    registry: &Registry,
) -> Result<MavenDownloaded, PackageReadingUnavailable> {
    registry.maven_download(None, &jar(), Unenforced).await
}

pub(crate) async fn served_bytes(registry: &Registry) -> Vec<u8> {
    let Ok(MavenDownloaded::Served(blob)) = downloaded(registry).await else {
        panic!("the jar is served");
    };
    let mut bytes = Vec::new();
    let mut content = blob.content;
    content
        .read_to_end(&mut bytes)
        .await
        .expect("the blob reads");
    bytes
}

fn is_upstream_failure(downloaded: &Result<MavenDownloaded, PackageReadingUnavailable>) -> bool {
    matches!(
        downloaded,
        Err(PackageReadingUnavailable::UpstreamFailed(_))
    )
}

/// An answer limiting requests, asking for a wait of `seconds`.
fn limiting(seconds: &str) -> Response<Vec<u8>> {
    let mut response = Response::new(Vec::new());
    *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
    response.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        seconds.parse().expect("a header"),
    );
    response
}

#[tokio::test]
async fn answers_that_its_upstream_limits_requests_with_the_wait_it_asks_for() {
    let upstream = an_upstream().await;
    upstream.serve(JAR_PATH, limiting("42"));
    let registry = mirroring(&upstream).await;

    let downloaded = downloaded(&registry).await;

    assert!(matches!(
        downloaded,
        Err(PackageReadingUnavailable::UpstreamLimited { retry_after })
            if retry_after == Some(std::time::Duration::from_secs(42))
    ));
}

#[tokio::test]
async fn serves_a_file_its_upstream_holds_on_its_first_download() {
    let upstream = an_upstream().await;
    let bytes = jar_bytes();
    upstream.serve_jar(&bytes, &[("sha1", sha1_of(&bytes))]);
    let registry = mirroring(&upstream).await;

    assert_eq!(served_bytes(&registry).await, bytes);
}

#[tokio::test]
async fn asks_its_upstream_for_a_file_once_however_often_it_is_downloaded() {
    let upstream = an_upstream().await;
    let bytes = jar_bytes();
    upstream.serve_jar(&bytes, &[("sha1", sha1_of(&bytes))]);
    let registry = mirroring(&upstream).await;

    served_bytes(&registry).await;
    served_bytes(&registry).await;

    assert_eq!(upstream.asked_for_the_jar(), 1);
}

#[tokio::test]
async fn asks_its_upstream_once_for_a_file_downloaded_by_several_at_once() {
    let upstream = an_upstream_answering_slowly().await;
    let bytes = jar_bytes();
    upstream.serve_jar(&bytes, &[("sha1", sha1_of(&bytes))]);
    let registry = mirroring(&upstream).await;

    let served = tokio::join!(
        served_bytes(&registry),
        served_bytes(&registry),
        served_bytes(&registry),
        served_bytes(&registry)
    );

    assert_eq!((upstream.asked_for_the_jar(), served.3), (1, bytes));
}

#[tokio::test]
async fn holds_nothing_for_a_file_its_upstream_does_not_hold() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;

    assert!(matches!(
        downloaded(&registry).await,
        Ok(MavenDownloaded::NotKept)
    ));
}

#[tokio::test]
async fn refuses_a_file_that_does_not_match_the_strongest_checksum_its_upstream_offers() {
    let upstream = an_upstream().await;
    let bytes = jar_bytes();
    upstream.serve_jar(
        &bytes,
        &[
            ("sha1", sha1_of(&bytes)),
            ("sha512", sha512_of(b"other bytes")),
        ],
    );
    let registry = mirroring(&upstream).await;

    assert!(is_upstream_failure(&downloaded(&registry).await));
}

#[tokio::test]
async fn keeps_nothing_of_a_file_that_does_not_match_its_checksum() {
    let upstream = an_upstream().await;
    let bytes = jar_bytes();
    upstream.serve_jar(&bytes, &[("sha1", sha1_of(b"other bytes"))]);
    let registry = mirroring(&upstream).await;

    downloaded(&registry).await.ok();
    downloaded(&registry).await.ok();

    assert_eq!(upstream.asked_for_the_jar(), 2);
}

#[tokio::test]
async fn refuses_a_file_its_upstream_offers_no_checksum_for() {
    let upstream = an_upstream().await;
    upstream.serve_jar(&jar_bytes(), &[]);
    let registry = mirroring(&upstream).await;

    assert!(is_upstream_failure(&downloaded(&registry).await));
}

#[tokio::test]
async fn reads_a_checksum_file_naming_the_file_after_its_digest() {
    let upstream = an_upstream().await;
    let bytes = jar_bytes();
    upstream.serve_jar(
        &bytes,
        &[("sha1", format!("{}  app-1.0.jar\n", sha1_of(&bytes)))],
    );
    let registry = mirroring(&upstream).await;

    assert_eq!(served_bytes(&registry).await, bytes);
}

#[tokio::test]
async fn answers_the_size_of_a_file_it_never_pulled_with_its_upstream_s() {
    let upstream = an_upstream().await;
    let bytes = jar_bytes();
    upstream.serve_jar(&bytes, &[("sha1", sha1_of(&bytes))]);
    let registry = mirroring(&upstream).await;

    let size = registry.maven_size(None, &jar(), Unenforced).await;

    assert_eq!(size, Some(bytes.len() as u64));
}

#[tokio::test]
async fn ingests_a_main_archive_it_pulls_through() {
    let upstream = an_upstream().await;
    let bytes = jar_bytes();
    upstream.serve_jar(&bytes, &[("sha1", sha1_of(&bytes))]);
    let registry = mirroring(&upstream).await;

    served_bytes(&registry).await;

    let digest = format!("sha256:{}", hex(&sha2::Sha256::digest(&bytes)));
    assert_eq!(registry.ingested(&digest).await.len(), 1);
}

#[tokio::test]
async fn signs_in_to_its_upstream_with_the_credentials_kept_for_its_host() {
    let upstream = an_upstream_signing_in(Some("robot:hunter2")).await;
    let bytes = jar_bytes();
    upstream.serve_jar(&bytes, &[("sha1", sha1_of(&bytes))]);
    let host = upstream.origin.trim_start_matches("http://");
    let auth = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode("robot:hunter2")
    };
    let docker_config = format!(r#"{{"auths":{{"{host}":{{"auth":"{auth}"}}}}}}"#);
    let registry =
        Registry::declaring_with_docker_config(&declaration(&upstream), &docker_config).await;

    assert_eq!(served_bytes(&registry).await, bytes);
}

#[tokio::test]
async fn follows_a_redirect_within_its_upstream() {
    let upstream = an_upstream().await;
    let bytes = jar_bytes();
    upstream.serve(
        JAR_PATH,
        redirect_to(&format!("{}/moved/app-1.0.jar", upstream.origin)),
    );
    upstream.serve("/moved/app-1.0.jar", ok(bytes.clone()));
    upstream.serve(&format!("{JAR_PATH}.sha1"), ok(sha1_of(&bytes)));
    let registry = mirroring(&upstream).await;

    assert_eq!(served_bytes(&registry).await, bytes);
}

#[tokio::test]
async fn refuses_a_redirect_to_a_loopback_address_on_another_origin_without_asking_it() {
    let elsewhere = an_upstream().await;
    let upstream = an_upstream().await;
    let bytes = jar_bytes();
    elsewhere.serve("/app-1.0.jar", ok(bytes.clone()));
    upstream.serve(
        JAR_PATH,
        redirect_to(&format!("{}/app-1.0.jar", elsewhere.origin)),
    );
    upstream.serve(&format!("{JAR_PATH}.sha1"), ok(sha1_of(&bytes)));
    let registry = mirroring(&upstream).await;

    let downloaded = downloaded(&registry).await;

    assert!(is_upstream_failure(&downloaded));
    assert!(elsewhere.asked_signed_in().is_empty());
}

#[tokio::test]
async fn asks_its_upstream_for_a_snapshot_build_in_its_snapshot_s_directory() {
    let upstream = an_upstream().await;
    let bytes = jar_bytes();
    let build = "/maven2/com/acme/app/1.0-SNAPSHOT/app-1.0-20261223.021500-1.jar";
    upstream.serve(build, ok(bytes.clone()));
    upstream.serve(&format!("{build}.sha1"), ok(sha1_of(&bytes)));
    let registry = mirroring(&upstream).await;
    let coordinates = MavenCoordinates {
        version: "1.0-20261223.021500-1".to_owned(),
        ..jar()
    };

    let downloaded = registry
        .maven_download(None, &coordinates, Unenforced)
        .await;

    assert!(matches!(downloaded, Ok(MavenDownloaded::Served(_))));
}

#[tokio::test]
async fn lists_no_release_by_a_pom_pulled_through_alone_whose_jar_its_upstream_may_hold() {
    let upstream = an_upstream().await;
    let bytes = jar_bytes();
    let pom = jar().pom();
    upstream.serve("/maven2/com/acme/app/1.0/app-1.0.pom", ok(bytes.clone()));
    upstream.serve(
        "/maven2/com/acme/app/1.0/app-1.0.pom.sha1",
        ok(sha1_of(&bytes)),
    );
    let registry = mirroring(&upstream).await;
    registry.maven_downloaded(None, &pom, Unenforced).await;
    let authority = registry
        .kept(&registry.name)
        .await
        .expect("the registry declares its repository")
        .authority()
        .as_uuid();

    let listed = registry
        .placements()
        .listed(&[authority], &ArtefactQuery::default(), None, 50)
        .await
        .expect("the placements read");

    assert_eq!(
        (registry.deployed_at(&pom).await.is_some(), listed.len()),
        (true, 0)
    );
}

/// An upstream holding the jar and its pom, each with only a SHA-1 checksum beside it, as many
/// files on Maven Central have.
async fn an_upstream_holding_the_release() -> Upstream {
    let upstream = an_upstream().await;
    let bytes = jar_bytes();
    let pom = "/maven2/com/acme/app/1.0/app-1.0.pom";
    upstream.serve(pom, ok(b"<project/>".to_vec()));
    upstream.serve(&format!("{pom}.sha1"), ok(sha1_of(b"<project/>")));
    upstream.serve_jar(&bytes, &[("sha1", sha1_of(&bytes))]);
    upstream
}

#[tokio::test]
async fn a_pom_asks_its_upstream_for_itself_once_then_for_its_checksums_strongest_first_until_one_answers()
 {
    let upstream = an_upstream_holding_the_release().await;
    let registry = mirroring(&upstream).await;
    registry.enforcing_policy().await;

    registry
        .maven_download(
            None,
            &jar().pom(),
            crate::oci_enforcement::Deciding::always(vauban_policy_contract::PullDecision::Serve),
        )
        .await
        .expect("the download answers");

    let pom = "/maven2/com/acme/app/1.0/app-1.0.pom";
    assert_eq!(
        upstream.asked(),
        [
            pom.to_owned(),
            format!("{pom}.sha512"),
            format!("{pom}.sha256"),
            format!("{pom}.sha1"),
        ]
    );
}

#[tokio::test]
async fn refuses_for_good_a_file_that_would_take_the_remote_past_its_quota() {
    let upstream = an_upstream().await;
    let jar = jar_bytes();
    upstream.serve_jar(&jar, &[("sha1", sha1_of(&jar))]);
    let registry = Registry::declaring_all(&[format!("{};quota=4", declaration(&upstream))]).await;

    assert!(matches!(
        downloaded(&registry).await,
        Err(PackageReadingUnavailable::PastQuota)
    ));
}
