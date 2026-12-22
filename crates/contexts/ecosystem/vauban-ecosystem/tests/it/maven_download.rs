//! The files and checksums Maven resolves from a repository, as far as policy lets a release pass.

use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use tower::ServiceExt;
use vauban_ecosystem::infrastructure::http::maven::{Maven, router};

use crate::maven::Declared;
use crate::support::{Deployments, Downloads, FILE_BYTES, FILE_SHA1, Holding, TOKEN, Tokens};

const RELEASE: &str = "/maven/team/java/com/acme/app/1.0";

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
    let request = Request::builder()
        .method(method)
        .uri(format!("{RELEASE}/{file}"))
        .header("authorization", format!("Bearer {TOKEN}"))
        .body(Body::empty())
        .expect("a request");
    let maven = Maven::new(
        Tokens,
        Tokens,
        Declared,
        Deployments::default(),
        Downloads::holding(holding),
    );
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
async fn refuses_a_file_of_a_release_policy_cannot_judge_saying_why() {
    let download = get(Holding::Unjudgeable, "app-1.0.war").await;

    assert_eq!(
        (download.status, download.text()),
        (
            StatusCode::FORBIDDEN,
            "This release's packaging is not judged yet; an enforced repository refuses it\n"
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
