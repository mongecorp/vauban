//! The npm registry a remote repository pulls through from, spoken to as npm's own client does:
//! a package's document by its name, a tarball on the upstream's own origin, each read within a
//! bound, and no redirect followed to another origin.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;
use vauban_memory_budget::MemoryBudget;
use vauban_registry::application::port::{PackageUpstream, PackageUpstreamError};
use vauban_registry::domain::Upstream;
use vauban_registry::infrastructure::npm_upstream::{
    HttpPackageUpstream, MAX_UPSTREAM_PACKUMENT_BYTES, MAX_UPSTREAM_TARBALL_BYTES,
};

/// What the fake upstream was asked: each path and its authorization.
type Asked = Arc<Mutex<Vec<(String, Option<String>)>>>;

#[derive(Clone)]
struct Fake {
    asked: Asked,
    elsewhere: String,
}

async fn answer(State(fake): State<Fake>, request: Request) -> Response {
    let path = request.uri().path().to_owned();
    let authorization = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    fake.asked
        .lock()
        .expect("the record is not poisoned")
        .push((path.clone(), authorization));
    match path.as_str() {
        "/left-pad" => axum::Json(json!({ "name": "left-pad", "versions": {} })).into_response(),
        "/@scope%2Fpad" | "/@scope%2fpad" => {
            axum::Json(json!({ "name": "@scope/pad", "versions": {} })).into_response()
        }
        "/huge" => vec![b' '; MAX_UPSTREAM_PACKUMENT_BYTES + 1].into_response(),
        "/left-pad/-/left-pad-1.0.0.tgz" => b"left-pad 1.0.0".to_vec().into_response(),
        "/largest/-/largest-1.0.0.tgz" => vec![0u8; MAX_UPSTREAM_TARBALL_BYTES].into_response(),
        "/huge/-/huge-1.0.0.tgz" => vec![0u8; MAX_UPSTREAM_TARBALL_BYTES + 1].into_response(),
        "/moved/-/moved-1.0.0.tgz" => {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::LOCATION,
                format!("{}/stolen.tgz", fake.elsewhere)
                    .parse()
                    .expect("a location"),
            );
            (StatusCode::FOUND, headers).into_response()
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

/// A fake upstream served over TCP, and another origin it may redirect to.
struct Served {
    upstream: Upstream,
    asked: Asked,
    elsewhere: Asked,
}

async fn listening(fake: Fake) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a local port");
    let address = listener.local_addr().expect("a bound address");
    let router = Router::new().fallback(answer).with_state(fake);
    tokio::spawn(async move { axum::serve(listener, router).await });
    format!("http://{address}")
}

async fn served() -> Served {
    let elsewhere: Asked = Arc::default();
    let elsewhere_origin = listening(Fake {
        asked: elsewhere.clone(),
        elsewhere: String::new(),
    })
    .await;
    let asked: Asked = Arc::default();
    let origin = listening(Fake {
        asked: asked.clone(),
        elsewhere: elsewhere_origin,
    })
    .await;
    Served {
        upstream: origin.parse().expect("an upstream"),
        asked,
        elsewhere,
    }
}

impl Served {
    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.upstream.registry())
    }
}

#[tokio::test]
async fn reads_a_package_s_document_by_its_name() {
    let served = served().await;

    let packument = HttpPackageUpstream::new()
        .packument(&served.upstream, "left-pad")
        .await
        .expect("upstream answers")
        .expect("a document");

    assert!(packument.document().starts_with(br#"{"name":"left-pad""#));
}

#[tokio::test]
async fn reads_a_scoped_package_with_the_slash_in_its_name_encoded() {
    let served = served().await;

    let packument = HttpPackageUpstream::new()
        .packument(&served.upstream, "@scope/pad")
        .await
        .expect("upstream answers")
        .expect("a document");

    assert!(packument.document().starts_with(br#"{"name":"@scope/pad""#));
}

#[tokio::test]
async fn answers_no_document_for_a_package_upstream_does_not_know() {
    let served = served().await;

    let packument = HttpPackageUpstream::new()
        .packument(&served.upstream, "unknown")
        .await
        .expect("upstream answers");

    assert_eq!(packument, None);
}

#[tokio::test]
async fn refuses_a_document_larger_than_any_it_reads() {
    let served = served().await;

    let packument = HttpPackageUpstream::new()
        .packument(&served.upstream, "huge")
        .await;

    assert!(matches!(
        packument,
        Err(PackageUpstreamError::TooLarge { .. })
    ));
}

#[tokio::test]
async fn reads_a_tarball_upstream_serves_on_its_own_origin() {
    let served = served().await;

    let tarball = HttpPackageUpstream::new()
        .tarball(
            &served.upstream,
            &served.url("/left-pad/-/left-pad-1.0.0.tgz"),
        )
        .await
        .expect("upstream answers");

    assert_eq!(tarball, Some("left-pad 1.0.0".into()));
}

#[tokio::test]
async fn refuses_a_tarball_larger_than_any_it_reads() {
    let served = served().await;

    let tarball = HttpPackageUpstream::new()
        .tarball(&served.upstream, &served.url("/huge/-/huge-1.0.0.tgz"))
        .await;

    let refused = tarball.expect_err("the tarball is refused");
    assert_eq!(
        refused.to_string(),
        "the upstream's file is 65 MiB, more than the 64 MiB this registry reads"
    );
}

#[tokio::test]
async fn reads_a_third_of_the_largest_tarballs_once_one_of_two_is_let_go() {
    let served = served().await;
    let upstream =
        HttpPackageUpstream::new().within(MemoryBudget::of(4 * MAX_UPSTREAM_TARBALL_BYTES));
    let url = served.url("/largest/-/largest-1.0.0.tgz");
    let read = || async {
        upstream
            .tarball(&served.upstream, &url)
            .await
            .expect("upstream answers")
            .expect("a tarball")
    };
    let (first, _second) = (read().await, read().await);

    let waiting = tokio::time::timeout(Duration::from_secs(1), read()).await;
    drop(first);
    let third = read().await;

    assert!(waiting.is_err());
    assert_eq!(third.len(), MAX_UPSTREAM_TARBALL_BYTES);
}

#[tokio::test]
async fn does_not_ask_for_a_tarball_on_another_origin() {
    let served = served().await;

    let tarball = HttpPackageUpstream::new()
        .tarball(&served.upstream, "http://169.254.169.254/latest/meta-data")
        .await;

    assert!(matches!(
        tarball,
        Err(PackageUpstreamError::ElsewhereServed)
    ));
}

#[tokio::test]
async fn does_not_follow_a_tarball_redirected_to_another_origin() {
    let served = served().await;

    let tarball = HttpPackageUpstream::new()
        .tarball(&served.upstream, &served.url("/moved/-/moved-1.0.0.tgz"))
        .await;

    assert!(matches!(tarball, Err(PackageUpstreamError::Refused(302))));
    assert!(
        served
            .elsewhere
            .lock()
            .expect("the record is not poisoned")
            .is_empty()
    );
}

#[tokio::test]
async fn sends_no_token_listed_for_another_host() {
    let served = served().await;
    let npmrc = "//registry.npmjs.org/:_authToken=npm_secret";

    HttpPackageUpstream::with_npmrc(npmrc)
        .packument(&served.upstream, "left-pad")
        .await
        .expect("upstream answers");

    assert_eq!(
        *served.asked.lock().expect("the record is not poisoned"),
        [("/left-pad".to_owned(), None)]
    );
}
