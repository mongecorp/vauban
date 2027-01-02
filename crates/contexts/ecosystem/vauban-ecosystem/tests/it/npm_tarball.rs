//! The tarball `npm install` downloads, as far as policy lets it pass.

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use serde_json::json;
use tower::ServiceExt;
use vauban_ecosystem::domain::Publication;
use vauban_ecosystem::infrastructure::http::npm::{Npm, router};
use vauban_public_origin::{PublicOrigin, TrustedProxies};

use crate::logged::Logged;
use crate::support::{Advisories, Answering, Declared, Packages, TOKEN, Tokens, declared};

const HELLO_INTEGRITY: &str = "sha512-m3HSJL1i83hdltRq0+o9czGb+8KJDKra4t/3JRlnPKcjI8PZm6XBHXx6zG4UuMXaDEZjR1wuXDre9G9zvN7AQw==";
const TARBALL: &str = "/npm/team/js/left-pad/-/left-pad-1.0.0.tgz";

/// `left-pad@1.0.0`, whose tarball is `hello`, kept in `team/js` and readable by the token.
fn holding_left_pad(answering: Answering) -> Packages {
    let packages = Packages::answering(answering);
    let document = json!({
        "name": "left-pad",
        "versions": { "1.0.0": {
            "name": "left-pad",
            "version": "1.0.0",
            "dist": { "integrity": HELLO_INTEGRITY }
        }},
        "_attachments": { "left-pad-1.0.0.tgz": { "data": "aGVsbG8=", "length": 5 } }
    });
    let publication = Publication::read("left-pad", &serde_json::to_vec(&document).unwrap())
        .expect("a valid publication");
    packages
        .kept
        .lock()
        .unwrap()
        .push(("team/js".to_owned(), publication));
    packages
}

struct Download {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: Vec<u8>,
}

async fn download(
    npm: Npm<Tokens, Tokens, Declared, Packages, Advisories>,
    path: &str,
    token: Option<&str>,
) -> Download {
    asked(npm, Method::GET, path, token).await
}

async fn asked(
    npm: Npm<Tokens, Tokens, Declared, Packages, Advisories>,
    method: Method,
    path: &str,
    token: Option<&str>,
) -> Download {
    let mut request = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let response = router(npm)
        .oneshot(request.body(Body::empty()).expect("a request"))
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

fn npm(packages: Packages) -> Npm<Tokens, Tokens, Declared, Packages, Advisories> {
    Npm::new(Tokens, Tokens, declared(), packages, Advisories::default())
}

fn error_of(download: &Download) -> String {
    serde_json::from_slice::<serde_json::Value>(&download.body).expect("a JSON body")["error"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

fn retry_after(download: &Download) -> Option<&str> {
    download
        .headers
        .get(header::RETRY_AFTER)
        .map(|value| value.to_str().expect("a header"))
}

#[tokio::test]
async fn serves_the_tarball_s_bytes() {
    let download = download(npm(holding_left_pad(Answering::Kept)), TARBALL, Some(TOKEN)).await;

    assert_eq!(
        (
            download.status,
            download
                .headers
                .get(header::CONTENT_TYPE)
                .map(|value| value.to_str().unwrap()),
            download
                .headers
                .get(header::CONTENT_LENGTH)
                .map(|value| value.to_str().unwrap()),
            download.body.as_slice()
        ),
        (
            StatusCode::OK,
            Some("application/octet-stream"),
            Some("5"),
            b"hello".as_slice()
        )
    );
}

#[tokio::test]
async fn refuses_a_tarball_for_its_signature_telling_why_and_what_clears_it() {
    let download = download(
        npm(holding_left_pad(Answering::RefusedForItsSignature)),
        TARBALL,
        Some(TOKEN),
    )
    .await;

    assert_eq!(
        error_of(&download),
        "the download is refused by policy: rule `signed`, denial dn_0000. It is unsigned. That \
         is not a known vulnerability."
            .to_owned()
    );
}

#[tokio::test]
async fn refuses_a_tarball_policy_refuses_naming_the_rule_and_the_denial() {
    let download = download(
        npm(holding_left_pad(Answering::RefusedByPolicy)),
        TARBALL,
        Some(TOKEN),
    )
    .await;

    assert_eq!(
        (download.status, error_of(&download)),
        (
            StatusCode::FORBIDDEN,
            "the download is refused by policy: rule `no-critical`, denial dn_0000".to_owned()
        )
    );
}

#[tokio::test]
async fn refuses_a_tarball_policy_refuses_without_asking_for_a_retry() {
    let download = download(
        npm(holding_left_pad(Answering::RefusedByPolicy)),
        TARBALL,
        Some(TOKEN),
    )
    .await;

    assert_eq!(download.headers.get(header::RETRY_AFTER), None);
}

#[tokio::test]
async fn answers_a_tarball_being_evaluated_with_when_to_ask_again() {
    let download = download(
        npm(holding_left_pad(Answering::BeingEvaluated)),
        TARBALL,
        Some(TOKEN),
    )
    .await;

    assert_eq!(
        (download.status, retry_after(&download), error_of(&download)),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("7"),
            "the version is being evaluated by policy; retry shortly".to_owned()
        )
    );
}

#[tokio::test]
async fn answers_a_tarball_that_could_not_be_evaluated_with_no_retry_naming_the_step() {
    for (answering, failed) in [
        (
            Answering::CompositionGivenUp,
            "reading its composition failed",
        ),
        (
            Answering::MatchingGivenUp,
            "matching it against the advisories failed",
        ),
    ] {
        let download = download(npm(holding_left_pad(answering)), TARBALL, Some(TOKEN)).await;

        assert_eq!(
            (download.status, retry_after(&download), error_of(&download)),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                None,
                format!(
                    "the version could not be evaluated: {failed}; an operator has to act before it can be installed"
                )
            )
        );
    }
}

#[tokio::test]
async fn answers_a_tarball_policy_cannot_be_asked_about_with_when_to_ask_again() {
    let download = download(
        npm(holding_left_pad(Answering::PolicyUnavailable)),
        TARBALL,
        Some(TOKEN),
    )
    .await;

    assert_eq!(
        (download.status, retry_after(&download), error_of(&download)),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("31"),
            "policy cannot be asked right now; retry later".to_owned()
        )
    );
}

#[tokio::test]
async fn addresses_the_denial_under_the_install_s_public_address() {
    let origin = PublicOrigin::new(
        Some("https://vauban.example.org"),
        TrustedProxies::default(),
    );

    let download = download(
        npm(holding_left_pad(Answering::RefusedByPolicy)).reached_through(origin),
        TARBALL,
        Some(TOKEN),
    )
    .await;

    assert!(
        error_of(&download).ends_with("denial https://vauban.example.org/denials/dn_0000"),
        "{}",
        error_of(&download)
    );
}

#[tokio::test]
async fn a_version_never_published_is_not_found() {
    let download = download(
        npm(holding_left_pad(Answering::Kept)),
        "/npm/team/js/left-pad/-/left-pad-9.9.9.tgz",
        Some(TOKEN),
    )
    .await;

    assert_eq!(
        (download.status, error_of(&download)),
        (StatusCode::NOT_FOUND, "Not found".to_owned())
    );
}

#[tokio::test]
async fn a_file_that_is_no_tarball_of_the_package_is_not_found() {
    let download = download(
        npm(holding_left_pad(Answering::Kept)),
        "/npm/team/js/left-pad/-/right-pad-1.0.0.tgz",
        Some(TOKEN),
    )
    .await;

    assert_eq!(download.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn asks_an_anonymous_client_to_authenticate_for_a_tarball_it_does_not_reach() {
    let mut packages = holding_left_pad(Answering::Kept);
    packages = {
        packages
            .kept
            .lock()
            .unwrap()
            .iter_mut()
            .for_each(|(repository, _)| *repository = "open/js".to_owned());
        packages
    };

    let download = download(
        npm(packages),
        "/npm/open/js/left-pad/-/left-pad-9.9.9.tgz",
        None,
    )
    .await;

    assert_eq!(download.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn is_unavailable_while_the_packages_are() {
    let download = download(
        npm(Packages::answering(Answering::Unavailable)),
        TARBALL,
        Some(TOKEN),
    )
    .await;

    assert_eq!(download.status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn logs_a_download_its_upstream_limits_as_a_warning_not_an_error() {
    let logged = Logged::listening();

    download(
        npm(Packages::answering(Answering::UpstreamLimiting(Some(42)))),
        TARBALL,
        Some(TOKEN),
    )
    .await;

    let log = logged.text();
    assert!(log.contains("WARN") && !log.contains("ERROR"), "{log}");
}

#[tokio::test]
async fn is_unavailable_with_the_upstream_s_wait_while_it_limits_requests() {
    let download = download(
        npm(Packages::answering(Answering::UpstreamLimiting(Some(42)))),
        TARBALL,
        Some(TOKEN),
    )
    .await;

    assert_eq!(
        (
            download.status,
            download
                .headers
                .get("retry-after")
                .and_then(|value| value.to_str().ok())
        ),
        (StatusCode::SERVICE_UNAVAILABLE, Some("42"))
    );
}

#[tokio::test]
async fn serves_a_scoped_tarball_named_without_its_scope() {
    let packages = holding_left_pad(Answering::Kept);
    packages
        .kept
        .lock()
        .unwrap()
        .iter_mut()
        .for_each(|(_, publication)| publication.package = "@team/left-pad".to_owned());

    let download = download(
        npm(packages),
        "/npm/team/js/@team/left-pad/-/left-pad-1.0.0.tgz",
        Some(TOKEN),
    )
    .await;

    assert_eq!(
        (download.status, download.body.as_slice()),
        (StatusCode::OK, b"hello".as_slice())
    );
}

#[tokio::test]
async fn tells_a_head_of_a_tarball_policy_refuses_its_type_and_length_without_asking_policy() {
    let headed = asked(
        npm(holding_left_pad(Answering::RefusedByPolicy)),
        Method::HEAD,
        TARBALL,
        Some(TOKEN),
    )
    .await;

    assert_eq!(
        (
            headed.status,
            headed
                .headers
                .get(header::CONTENT_LENGTH)
                .map(|value| value.to_str().unwrap())
        ),
        (StatusCode::OK, Some("5"))
    );
}

#[tokio::test]
async fn is_refused_for_good_with_the_reason_past_the_repository_s_quota() {
    let download = download(
        npm(Packages::answering(Answering::QuotaExceeded)),
        TARBALL,
        Some(TOKEN),
    )
    .await;

    assert_eq!(download.status, StatusCode::FORBIDDEN);
    assert!(error_of(&download).contains("quota"));
}
