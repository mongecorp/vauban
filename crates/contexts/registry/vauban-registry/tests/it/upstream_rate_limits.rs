//! An upstream that says when to ask again is limiting requests, not lacking the file: a remote
//! answers that as a failure, keeps nothing as absent for it, and asks again next time.

use axum::http::{StatusCode, header};
use axum::response::Response;

use crate::logged::Logged;
use crate::maven_remote::{
    Upstream, an_upstream, downloaded, jar_bytes, mirroring, ok, served_bytes, sha1_of,
};
use crate::npm_remote::Unenforced;
use crate::oci::Registry;
use vauban_registry::application::{MavenDownloaded, PackageReadingUnavailable};

const JAR_PATH: &str = "/maven2/com/acme/app/1.0/app-1.0.jar";
const METADATA_PATH: &str = "/maven2/com/acme/app/maven-metadata.xml";

/// Central's answer to an address it limits: not found, and when to ask again.
fn limited_as_not_found() -> Response<Vec<u8>> {
    answered_with(StatusCode::NOT_FOUND, Some("80698"))
}

fn answered_with(status: StatusCode, retry_after: Option<&str>) -> Response<Vec<u8>> {
    let mut response = Response::new(b"x".to_vec());
    *response.status_mut() = status;
    if let Some(retry_after) = retry_after {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, retry_after.parse().expect("a header"));
    }
    response
}

/// Whether `downloaded` says its upstream limits requests, asking for `retry_after`.
fn is_upstream_limiting(
    downloaded: &Result<MavenDownloaded, PackageReadingUnavailable>,
    retry_after: Option<u64>,
) -> bool {
    matches!(
        downloaded,
        Err(PackageReadingUnavailable::UpstreamLimited { retry_after: asked })
            if *asked == retry_after.map(std::time::Duration::from_secs)
    )
}

fn asked_for(upstream: &Upstream, path: &str) -> usize {
    upstream
        .asked()
        .iter()
        .filter(|asked| *asked == path)
        .count()
}

async fn versions(registry: &Registry) -> Result<Vec<String>, PackageReadingUnavailable> {
    let listed = registry
        .maven_versions_answer(None, "com.acme", "app", Unenforced)
        .await?;
    Ok(listed.map(|listed| listed.versions).unwrap_or_default())
}

#[tokio::test]
async fn answers_a_not_found_that_says_when_to_ask_again_as_its_upstream_limiting_requests() {
    let upstream = an_upstream().await;
    upstream.serve(JAR_PATH, limited_as_not_found());
    let registry = mirroring(&upstream).await;

    assert!(is_upstream_limiting(
        &downloaded(&registry).await,
        Some(80698)
    ));
}

#[tokio::test]
async fn answers_too_many_requests_as_its_upstream_limiting_requests_with_no_wait_it_did_not_give()
{
    let upstream = an_upstream().await;
    upstream.serve(JAR_PATH, answered_with(StatusCode::TOO_MANY_REQUESTS, None));
    let registry = mirroring(&upstream).await;

    assert!(is_upstream_limiting(&downloaded(&registry).await, None));
}

#[tokio::test]
async fn serves_the_file_once_its_upstream_stops_limiting_requests() {
    let upstream = an_upstream().await;
    upstream.serve(JAR_PATH, limited_as_not_found());
    let registry = mirroring(&upstream).await;
    downloaded(&registry).await.ok();
    let bytes = jar_bytes();
    upstream.serve_jar(&bytes, &[("sha1", sha1_of(&bytes))]);

    assert_eq!(served_bytes(&registry).await, bytes);
}

#[tokio::test]
async fn asks_its_upstream_once_for_a_file_it_does_not_have() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;

    downloaded(&registry).await.ok();

    assert_eq!(asked_for(&upstream, JAR_PATH), 1);
}

#[tokio::test]
async fn answers_its_upstream_limiting_requests_for_metadata_and_asks_again_next_time() {
    let upstream = an_upstream().await;
    upstream.serve(METADATA_PATH, limited_as_not_found());
    let registry = mirroring(&upstream).await;

    let first = versions(&registry).await;
    upstream.serve(
        METADATA_PATH,
        ok(b"<metadata><versioning><versions><version>1.0</version></versions></versioning></metadata>".to_vec()),
    );

    assert_eq!(
        (
            matches!(
                first,
                Err(PackageReadingUnavailable::UpstreamLimited { .. })
            ),
            versions(&registry).await.expect("listed")
        ),
        (true, vec!["1.0".to_owned()])
    );
}

#[tokio::test]
async fn logs_that_its_upstream_is_limiting_requests_and_until_when() {
    let upstream = an_upstream().await;
    upstream.serve(JAR_PATH, limited_as_not_found());
    let registry = mirroring(&upstream).await;
    let logged = Logged::listening();

    downloaded(&registry).await.ok();

    let said = logged.text();
    assert!(
        said.contains("an upstream is limiting requests") && said.contains("80698"),
        "{said}"
    );
}

#[tokio::test]
async fn checks_a_file_against_the_next_checksum_where_its_upstream_answers_one_saying_when_to_ask_again()
 {
    let upstream = an_upstream().await;
    let bytes = jar_bytes();
    upstream.serve_jar(&bytes, &[("sha1", sha1_of(&bytes))]);
    upstream.serve(&format!("{JAR_PATH}.sha256"), limited_as_not_found());
    let registry = mirroring(&upstream).await;

    assert_eq!(served_bytes(&registry).await, bytes);
}

#[tokio::test]
async fn answers_its_upstream_limiting_requests_when_no_checksum_beside_the_file_is_answered() {
    let upstream = an_upstream().await;
    upstream.serve(JAR_PATH, ok(jar_bytes()));
    upstream.serve(&format!("{JAR_PATH}.sha1"), limited_as_not_found());
    let registry = mirroring(&upstream).await;

    assert!(is_upstream_limiting(
        &downloaded(&registry).await,
        Some(80698)
    ));
}

#[tokio::test]
async fn answers_the_longest_wait_its_upstream_asks_for_when_it_limits_every_checksum() {
    let upstream = an_upstream().await;
    upstream.serve(JAR_PATH, ok(jar_bytes()));
    for (extension, seconds) in [
        ("sha512", "10"),
        ("sha256", "60"),
        ("sha1", "30"),
        ("md5", "20"),
    ] {
        upstream.serve(
            &format!("{JAR_PATH}.{extension}"),
            answered_with(StatusCode::TOO_MANY_REQUESTS, Some(seconds)),
        );
    }
    let registry = mirroring(&upstream).await;

    assert!(is_upstream_limiting(&downloaded(&registry).await, Some(60)));
}
