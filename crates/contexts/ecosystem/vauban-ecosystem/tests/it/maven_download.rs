//! The files and checksums Maven resolves from a repository, as far as policy lets a release pass.

use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use tower::ServiceExt;
use vauban_ecosystem::domain::{ChecksumAlgorithm, artifact_metadata, version_metadata};
use vauban_ecosystem::infrastructure::http::maven::{Maven, router};
use vauban_public_origin::{PublicOrigin, TrustedProxies};

use crate::logged::Logged;
use crate::maven::Declared;
use crate::support::{
    Deployments, Downloads, FILE_BYTES, FILE_SHA1, HELD_VERSIONS, Holding, LAST_UPDATED, TOKEN,
    Tokens, held_snapshot,
};

const ARTIFACT: &str = "/maven/team/java/com/acme/app";

struct Download {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Download {
    fn header(&self, name: header::HeaderName) -> Option<&str> {
        self.headers
            .get(name)
            .map(|value| value.to_str().expect("a header"))
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

async fn send(holding: Holding, method: Method, file: &str) -> Download {
    send_to(holding, method, &format!("{ARTIFACT}/1.0/{file}")).await
}

async fn send_to(holding: Holding, method: Method, uri: &str) -> Download {
    send_through(PublicOrigin::default(), holding, method, uri).await
}

async fn send_through(
    origin: PublicOrigin,
    holding: Holding,
    method: Method,
    uri: &str,
) -> Download {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {TOKEN}"))
        .body(Body::empty())
        .expect("a request");
    let maven = Maven::new(
        Tokens,
        Tokens,
        Declared,
        Deployments::default(),
        Downloads::holding(holding),
    )
    .reached_through(origin);
    let response = router(maven)
        .oneshot(request)
        .await
        .expect("the router answers");
    let status = response.status();
    let headers = response.headers().clone();
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body")
        .to_vec();
    Download {
        status,
        headers,
        body,
    }
}

async fn get(holding: Holding, file: &str) -> Download {
    send(holding, Method::GET, file).await
}

#[tokio::test]
async fn serves_a_jar_s_bytes_as_a_java_archive_of_its_length() {
    let download = get(Holding::Served, "app-1.0.jar").await;

    assert_eq!(
        (
            download.status,
            download.header(header::CONTENT_TYPE),
            download.header(header::CONTENT_LENGTH),
            download.body.as_slice(),
        ),
        (
            StatusCode::OK,
            Some("application/java-archive"),
            Some("13"),
            FILE_BYTES,
        )
    );
}

#[tokio::test]
async fn serves_a_pom_as_xml() {
    let download = get(Holding::Served, "app-1.0.pom").await;

    assert_eq!(
        download.header(header::CONTENT_TYPE),
        Some("application/xml")
    );
}

#[tokio::test]
async fn serves_a_file_of_another_extension_as_bytes() {
    let download = get(Holding::Served, "app-1.0-dist.zip").await;

    assert_eq!(
        download.header(header::CONTENT_TYPE),
        Some("application/octet-stream")
    );
}

#[tokio::test]
async fn answers_a_file_it_does_not_keep_as_not_found() {
    let download = get(Holding::Nothing, "app-1.0.jar").await;

    assert_eq!(download.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn refuses_a_file_for_its_signature_telling_why_and_what_clears_it() {
    let download = get(Holding::RefusedForItsSignature, "app-1.0.jar").await;

    assert_eq!(
        download.text(),
        "The download is refused by policy: rule `signed`, denial dn_0000. It is unsigned. That \
         is not a known vulnerability.\n"
            .to_owned()
    );
}

#[tokio::test]
async fn refuses_a_file_policy_refuses_naming_the_rule_and_the_denial() {
    let download = get(Holding::Refused, "app-1.0.jar").await;

    assert_eq!(
        (download.status, download.text()),
        (
            StatusCode::FORBIDDEN,
            "The download is refused by policy: rule `no-critical`, denial dn_0000\n".to_owned()
        )
    );
}

#[tokio::test]
async fn addresses_the_denial_under_the_install_s_public_address() {
    let origin = PublicOrigin::new(
        Some("https://vauban.example.org"),
        TrustedProxies::default(),
    );

    let download = send_through(
        origin,
        Holding::Refused,
        Method::GET,
        &format!("{ARTIFACT}/1.0/app-1.0.jar"),
    )
    .await;

    assert_eq!(
        download.text(),
        "The download is refused by policy: rule `no-critical`, denial \
         https://vauban.example.org/denials/dn_0000\n"
            .to_owned()
    );
}

#[tokio::test]
async fn refuses_a_file_of_a_release_without_a_main_archive_saying_why() {
    let download = get(Holding::WithoutMainArchive, "app-1.0-sources.jar").await;

    assert_eq!(
        (download.status, download.text()),
        (
            StatusCode::FORBIDDEN,
            "This release holds no main archive for policy to judge; an enforced repository \
             refuses it\n"
                .to_owned()
        )
    );
}

#[tokio::test]
async fn refuses_a_file_of_a_release_of_several_main_archives_its_pom_packages_none_of() {
    let download = get(Holding::WithSeveralMainArchives, "app-1.0.war").await;

    assert_eq!(
        (download.status, download.text()),
        (
            StatusCode::FORBIDDEN,
            "This release holds more than one main archive and its pom packages none of them; \
             an enforced repository refuses it\n"
                .to_owned()
        )
    );
}

#[tokio::test]
async fn answers_a_file_policy_is_still_evaluating_as_unavailable_until_its_retry() {
    let download = get(Holding::BeingEvaluated, "app-1.0.jar").await;

    assert_eq!(
        (download.status, download.header(header::RETRY_AFTER)),
        (StatusCode::SERVICE_UNAVAILABLE, Some("5"))
    );
}

#[tokio::test]
async fn answers_a_file_policy_cannot_be_asked_about_as_unavailable_until_its_retry() {
    let download = get(Holding::PolicyUnavailable, "app-1.0.jar").await;

    assert_eq!(
        (download.status, download.header(header::RETRY_AFTER)),
        (StatusCode::SERVICE_UNAVAILABLE, Some("30"))
    );
}

#[tokio::test]
async fn answers_a_file_whose_evaluation_was_given_up_on_as_unavailable_without_a_retry() {
    let download = get(Holding::CompositionGivenUp, "app-1.0.jar").await;

    assert_eq!(
        (download.status, download.header(header::RETRY_AFTER)),
        (StatusCode::SERVICE_UNAVAILABLE, None)
    );
}

#[tokio::test]
async fn answers_unavailable_while_the_files_cannot_be_read() {
    let download = get(Holding::Unavailable, "app-1.0.jar").await;

    assert_eq!(download.status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn answers_bad_gateway_when_a_remote_s_upstream_fails_it() {
    let download = get(Holding::UpstreamFailing, "app-1.0.jar").await;

    assert_eq!(download.status, StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn answers_unavailable_with_the_upstream_s_wait_when_it_limits_requests() {
    let download = get(Holding::UpstreamLimiting(Some(42)), "app-1.0.jar").await;

    assert_eq!(
        (download.status, download.header(header::RETRY_AFTER)),
        (StatusCode::SERVICE_UNAVAILABLE, Some("42"))
    );
}

#[tokio::test]
async fn answers_unavailable_with_no_wait_when_a_limiting_upstream_asks_for_none() {
    let download = get(Holding::UpstreamLimiting(None), "app-1.0.jar").await;

    assert_eq!(
        (download.status, download.header(header::RETRY_AFTER)),
        (StatusCode::SERVICE_UNAVAILABLE, None)
    );
}

#[tokio::test]
async fn says_the_upstream_limits_requests() {
    let download = get(Holding::UpstreamLimiting(Some(42)), "app-1.0.jar").await;

    assert!(
        download.text().contains("upstream limits requests"),
        "{}",
        download.text()
    );
}

#[tokio::test]
async fn logs_a_download_its_upstream_limits_as_a_warning_not_an_error() {
    let logged = Logged::listening();

    get(Holding::UpstreamLimiting(Some(42)), "app-1.0.jar").await;

    let log = logged.text();
    assert!(log.contains("WARN") && !log.contains("ERROR"), "{log}");
}

#[tokio::test]
async fn logs_a_download_its_upstream_fails_as_an_error() {
    let logged = Logged::listening();

    get(Holding::UpstreamFailing, "app-1.0.jar").await;

    assert!(logged.text().contains("ERROR"), "{}", logged.text());
}

#[tokio::test]
async fn answers_unavailable_with_the_upstream_s_wait_when_it_limits_reading_versions() {
    let download = get_metadata(Holding::UpstreamLimiting(Some(42)), "maven-metadata.xml").await;

    assert_eq!(
        (download.status, download.header(header::RETRY_AFTER)),
        (StatusCode::SERVICE_UNAVAILABLE, Some("42"))
    );
}

#[tokio::test]
async fn answers_a_head_with_the_file_s_type_and_length_and_no_bytes() {
    let download = send(Holding::Served, Method::HEAD, "app-1.0.jar").await;

    assert_eq!(
        (
            download.status,
            download.header(header::CONTENT_TYPE),
            download.header(header::CONTENT_LENGTH),
            download.body.len(),
        ),
        (
            StatusCode::OK,
            Some("application/java-archive"),
            Some("13"),
            0
        )
    );
}

#[tokio::test]
async fn answers_a_head_of_a_file_it_does_not_keep_as_not_found() {
    let download = send(Holding::Nothing, Method::HEAD, "app-1.0.jar").await;

    assert_eq!(download.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn serves_the_checksum_beside_a_file_as_its_hex() {
    let download = get(Holding::Served, "app-1.0.jar.sha1").await;

    assert_eq!(
        (download.status, download.text()),
        (StatusCode::OK, FILE_SHA1.to_owned())
    );
}

#[tokio::test]
async fn answers_a_checksum_of_a_file_it_does_not_keep_as_not_found() {
    let download = get(Holding::Nothing, "app-1.0.jar.sha1").await;

    assert_eq!(download.status, StatusCode::NOT_FOUND);
}

async fn get_metadata(holding: Holding, file: &str) -> Download {
    send_to(holding, Method::GET, &format!("{ARTIFACT}/{file}")).await
}

fn held_metadata() -> String {
    let versions = HELD_VERSIONS.map(str::to_owned);
    artifact_metadata("com.acme", "app", &versions, &[], LAST_UPDATED)
}

#[tokio::test]
async fn serves_an_artifact_s_metadata_listing_the_versions_it_holds_as_xml() {
    let download = get_metadata(Holding::Served, "maven-metadata.xml").await;

    assert_eq!(
        (
            download.status,
            download.header(header::CONTENT_TYPE),
            download.text(),
        ),
        (StatusCode::OK, Some("application/xml"), held_metadata())
    );
}

#[tokio::test]
async fn serves_each_checksum_of_the_metadata_as_the_hex_of_the_bytes_it_serves() {
    let algorithms = [
        ("sha1", ChecksumAlgorithm::Sha1),
        ("md5", ChecksumAlgorithm::Md5),
        ("sha256", ChecksumAlgorithm::Sha256),
        ("sha512", ChecksumAlgorithm::Sha512),
    ];
    for (extension, algorithm) in algorithms {
        let file = format!("maven-metadata.xml.{extension}");
        let download = get_metadata(Holding::Served, &file).await;

        assert_eq!(
            (download.status, download.text()),
            (StatusCode::OK, algorithm.digest(held_metadata().as_bytes())),
            "{file}"
        );
    }
}

#[tokio::test]
async fn answers_the_metadata_of_an_artifact_it_holds_nothing_of_as_not_found() {
    let download = get_metadata(Holding::Nothing, "maven-metadata.xml").await;

    assert_eq!(download.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn answers_a_checksum_of_the_metadata_of_an_artifact_it_holds_nothing_of_as_not_found() {
    let download = get_metadata(Holding::Nothing, "maven-metadata.xml.sha1").await;

    assert_eq!(download.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn answers_a_head_of_the_metadata_with_its_type_and_length_and_no_bytes() {
    let uri = format!("{ARTIFACT}/maven-metadata.xml");
    let download = send_to(Holding::Served, Method::HEAD, &uri).await;

    let length = held_metadata().len().to_string();
    assert_eq!(
        (
            download.status,
            download.header(header::CONTENT_TYPE),
            download.header(header::CONTENT_LENGTH),
            download.body.len(),
        ),
        (
            StatusCode::OK,
            Some("application/xml"),
            Some(length.as_str()),
            0
        )
    );
}

async fn get_snapshot_metadata(holding: Holding, file: &str) -> Download {
    send_to(
        holding,
        Method::GET,
        &format!("{ARTIFACT}/1.0-SNAPSHOT/{file}"),
    )
    .await
}

fn held_snapshot_metadata() -> String {
    version_metadata("com.acme", "app", "1.0-SNAPSHOT", &held_snapshot())
}

#[tokio::test]
async fn serves_a_snapshot_s_metadata_mapping_its_files_to_their_newest_builds_as_xml() {
    let download = get_snapshot_metadata(Holding::Served, "maven-metadata.xml").await;

    assert_eq!(
        (
            download.status,
            download.header(header::CONTENT_TYPE),
            download.text(),
        ),
        (
            StatusCode::OK,
            Some("application/xml"),
            held_snapshot_metadata()
        )
    );
}

#[tokio::test]
async fn serves_a_checksum_of_a_snapshot_s_metadata_as_the_hex_of_the_bytes_it_serves() {
    let download = get_snapshot_metadata(Holding::Served, "maven-metadata.xml.sha1").await;

    assert_eq!(
        (download.status, download.text()),
        (
            StatusCode::OK,
            ChecksumAlgorithm::Sha1.digest(held_snapshot_metadata().as_bytes())
        )
    );
}

#[tokio::test]
async fn answers_the_metadata_of_a_snapshot_it_holds_no_build_of_as_not_found() {
    let download = get_snapshot_metadata(Holding::Nothing, "maven-metadata.xml").await;

    assert_eq!(download.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn answers_bad_gateway_when_a_remote_s_upstream_fails_its_versions() {
    let download = get_metadata(Holding::UpstreamFailing, "maven-metadata.xml").await;

    assert_eq!(download.status, StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn answers_unavailable_while_the_versions_cannot_be_read() {
    let download = get_metadata(Holding::Unavailable, "maven-metadata.xml").await;

    assert_eq!(download.status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn refuses_for_good_with_the_reason_past_the_repository_s_quota() {
    let download = get(Holding::PastQuota, "app-1.0.jar").await;

    assert_eq!(
        (download.status, download.header(header::RETRY_AFTER)),
        (StatusCode::FORBIDDEN, None)
    );
    assert!(download.text().contains("quota"), "{}", download.text());
}
