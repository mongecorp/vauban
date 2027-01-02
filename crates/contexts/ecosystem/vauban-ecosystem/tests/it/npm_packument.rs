//! The packument `npm view` and `npm install` read.

use std::sync::atomic::Ordering;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use futures_util::future::join_all;
use serde_json::json;
use tower::ServiceExt;
use vauban_ecosystem::domain::Publication;
use vauban_ecosystem::infrastructure::http::npm::{Npm, router};
use vauban_public_origin::{PublicOrigin, TrustedProxies};

use crate::logged::Logged;
use vauban_memory_budget::{MIB, MemoryBudget};

use crate::support::{
    Advisories, Answer, Answering, FORGOTTEN_TOKEN, Packages, TOKEN, Tokens, UNANSWERED, answered,
    declared,
};

const ABBREVIATED: &str = "application/vnd.npm.install-v1+json";
const HELLO_INTEGRITY: &str = "sha512-m3HSJL1i83hdltRq0+o9czGb+8KJDKra4t/3JRlnPKcjI8PZm6XBHXx6zG4UuMXaDEZjR1wuXDre9G9zvN7AQw==";

/// `left-pad@1.0.0`, kept in `team/js`.
fn holding_left_pad() -> Packages {
    let packages = Packages::answering(Answering::Kept);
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

async fn get(
    npm: Npm<Tokens, Tokens, crate::support::Declared, Packages, Advisories>,
    path: &str,
    accept: &str,
) -> Answer {
    let request = Request::get(path)
        .header("host", "vauban.example")
        .header("authorization", format!("Bearer {TOKEN}"))
        .header("accept", accept)
        .body(Body::empty())
        .expect("a request");
    answered(router(npm), request).await
}

fn npm(packages: Packages) -> Npm<Tokens, Tokens, crate::support::Declared, Packages, Advisories> {
    Npm::new(Tokens, Tokens, declared(), packages, Advisories::default())
}

#[tokio::test]
async fn serves_the_packument_its_tarballs_at_the_host_the_client_reached() {
    let answer = get(
        npm(holding_left_pad()),
        "/npm/team/js/left-pad",
        "application/json",
    )
    .await;

    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(
        answer.body["versions"]["1.0.0"]["dist"],
        json!({
            "integrity": HELLO_INTEGRITY,
            "tarball": "http://vauban.example/npm/team/js/left-pad/-/left-pad-1.0.0.tgz"
        })
    );
}

#[tokio::test]
async fn points_the_tarballs_at_the_install_s_public_address_when_it_has_one() {
    let answer = get(
        npm(holding_left_pad()).reached_through(PublicOrigin::new(
            Some("https://vauban.example.org/"),
            TrustedProxies::default(),
        )),
        "/npm/team/js/left-pad",
        "application/json",
    )
    .await;

    assert_eq!(
        answer.body["versions"]["1.0.0"]["dist"]["tarball"],
        "https://vauban.example.org/npm/team/js/left-pad/-/left-pad-1.0.0.tgz"
    );
}

#[tokio::test]
async fn serves_the_abbreviated_form_to_a_client_that_accepts_it() {
    let answer = get(
        npm(holding_left_pad()),
        "/npm/team/js/left-pad",
        "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*",
    )
    .await;

    assert_eq!(
        answer
            .headers
            .get(header::CONTENT_TYPE)
            .map(|value| value.to_str().unwrap()),
        Some(ABBREVIATED)
    );
    assert!(answer.body.get("time").is_none());
    assert_eq!(answer.body["dist-tags"], json!({ "latest": "1.0.0" }));
}

#[tokio::test]
async fn serves_the_full_form_as_json() {
    let answer = get(
        npm(holding_left_pad()),
        "/npm/team/js/left-pad",
        "application/json",
    )
    .await;

    assert_eq!(
        answer
            .headers
            .get(header::CONTENT_TYPE)
            .map(|value| value.to_str().unwrap()),
        Some("application/json")
    );
    assert!(answer.body.get("time").is_some());
}

#[tokio::test]
async fn says_the_form_served_depends_on_what_the_client_accepts() {
    let answer = get(
        npm(holding_left_pad()),
        "/npm/team/js/left-pad",
        "application/json",
    )
    .await;

    assert_eq!(
        answer
            .headers
            .get(header::VARY)
            .map(|value| value.to_str().unwrap()),
        Some("Accept, Accept-Encoding")
    );
}

#[tokio::test]
async fn a_package_never_published_is_not_found() {
    let answer = get(
        npm(holding_left_pad()),
        "/npm/team/js/right-pad",
        "application/json",
    )
    .await;

    assert_eq!(
        (answer.status, answer.body),
        (StatusCode::NOT_FOUND, json!({ "error": "Not found" }))
    );
}

#[tokio::test]
async fn the_packument_is_unavailable_while_the_packages_are() {
    let answer = get(
        npm(Packages::answering(Answering::Unavailable)),
        "/npm/team/js/left-pad",
        "application/json",
    )
    .await;

    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn logs_a_packument_its_upstream_limits_as_a_warning_not_an_error() {
    let logged = Logged::listening();

    get(
        npm(Packages::answering(Answering::UpstreamLimiting(Some(42)))),
        "/npm/team/js/left-pad",
        "application/json",
    )
    .await;

    let log = logged.text();
    assert!(log.contains("WARN") && !log.contains("ERROR"), "{log}");
}

#[tokio::test]
async fn the_packument_is_unavailable_with_the_upstream_s_wait_while_it_limits_requests() {
    let answer = get(
        npm(Packages::answering(Answering::UpstreamLimiting(Some(42)))),
        "/npm/team/js/left-pad",
        "application/json",
    )
    .await;

    assert_eq!(
        (
            answer.status,
            answer
                .headers
                .get("retry-after")
                .and_then(|value| value.to_str().ok())
        ),
        (StatusCode::SERVICE_UNAVAILABLE, Some("42"))
    );
}

#[tokio::test]
async fn the_packument_says_the_upstream_limits_requests() {
    let answer = get(
        npm(Packages::answering(Answering::UpstreamLimiting(None))),
        "/npm/team/js/left-pad",
        "application/json",
    )
    .await;

    assert_eq!(
        answer.body,
        json!({ "error": "the upstream limits requests; retry later" })
    );
}

/// `@team/left-pad@1.0.0` and the legacy `JSONStream@1.0.0`, kept in `team/js`.
fn holding_scoped_and_legacy() -> Packages {
    let packages = Packages::answering(Answering::Kept);
    for package in ["@team/left-pad", "JSONStream"] {
        let document = json!({
            "name": package,
            "versions": { "1.0.0": {
                "name": package,
                "version": "1.0.0",
                "dist": { "integrity": HELLO_INTEGRITY }
            }},
            "_attachments": { "tarball.tgz": { "data": "aGVsbG8=", "length": 5 } }
        });
        let publication = Publication::read(package, &serde_json::to_vec(&document).unwrap())
            .expect("a valid publication");
        packages
            .kept
            .lock()
            .unwrap()
            .push(("team/js".to_owned(), publication));
    }
    packages
}

#[tokio::test]
async fn serves_a_scoped_package_s_packument_named_encoded_or_raw() {
    for path in [
        "/npm/team/js/@team%2fleft-pad",
        "/npm/team/js/@team/left-pad",
    ] {
        let answer = get(npm(holding_scoped_and_legacy()), path, "application/json").await;

        assert_eq!(
            (answer.status, answer.body["name"].clone()),
            (StatusCode::OK, json!("@team/left-pad")),
            "{path}"
        );
        assert_eq!(
            answer.body["versions"]["1.0.0"]["dist"]["tarball"],
            "http://vauban.example/npm/team/js/@team/left-pad/-/left-pad-1.0.0.tgz"
        );
    }
}

#[tokio::test]
async fn serves_a_legacy_name_npm_still_serves() {
    let answer = get(
        npm(holding_scoped_and_legacy()),
        "/npm/team/js/JSONStream",
        "application/json",
    )
    .await;

    assert_eq!(answer.status, StatusCode::OK);
}

/// Asks `router` for the packument at each of `paths` at once.
async fn get_at_once(router: &axum::Router, paths: &[&str]) -> Vec<Answer> {
    join_all(paths.iter().map(|path| get_as(router, TOKEN, path))).await
}

/// Asks `router` for the packument at `path` with `token`.
async fn get_as(router: &axum::Router, token: &str, path: &str) -> Answer {
    let request = Request::get(path)
        .header("host", "vauban.example")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .expect("a request");
    answered(router.clone(), request).await
}

#[tokio::test]
async fn assembles_two_packuments_at_once_however_many_are_asked_for() {
    let packages = holding_left_pad();
    let most_reading = packages.most_reading.clone();
    let paths: Vec<String> = (0..20).map(|n| format!("/npm/team/js/pad-{n}")).collect();
    let paths: Vec<&str> = paths.iter().map(String::as_str).collect();

    get_at_once(&router(npm(packages)), &paths).await;

    assert_eq!(most_reading.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn assembles_once_a_packument_several_requests_wait_for() {
    let packages = holding_left_pad();
    let reads = packages.reads.clone();

    let answers = get_at_once(&router(npm(packages)), &["/npm/team/js/left-pad"; 20]).await;

    assert!(
        answers
            .iter()
            .all(|answer| answer.body["name"] == "left-pad")
    );
    let the_two_begun_at_once_and_the_one_the_others_waited_for = 3;
    assert_eq!(
        reads.load(Ordering::SeqCst),
        the_two_begun_at_once_and_the_one_the_others_waited_for
    );
}

#[tokio::test]
async fn assembles_apart_what_each_caller_waits_for() {
    let packages = holding_left_pad();
    let reads = packages.reads.clone();
    let router = router(npm(packages));
    let asked_by = |token| get_as(&router, token, "/npm/team/js/left-pad");

    join_all([TOKEN, TOKEN, TOKEN, FORGOTTEN_TOKEN, TOKEN, FORGOTTEN_TOKEN].map(asked_by)).await;

    let the_two_begun_at_once_and_one_for_each_caller = 4;
    assert_eq!(
        reads.load(Ordering::SeqCst),
        the_two_begun_at_once_and_one_for_each_caller
    );
}

#[tokio::test]
async fn a_request_that_leaves_hands_its_turn_to_those_waiting_with_it() {
    let router = router(npm(holding_left_pad()));
    let asked = || Box::pin(get_as(&router, TOKEN, "/npm/team/js/left-pad"));
    let (mut first, mut second, mut leaving, mut staying) = (asked(), asked(), asked(), asked());
    assert!(futures_util::poll!(&mut first).is_pending());
    assert!(futures_util::poll!(&mut second).is_pending());
    assert!(futures_util::poll!(&mut leaving).is_pending());
    assert!(futures_util::poll!(&mut staying).is_pending());

    drop(leaving);

    let (_, _, answer) = futures_util::join!(first, second, staying);
    assert_eq!(answer.body["name"], "left-pad");
}

#[tokio::test]
async fn packages_waiting_on_their_upstream_hold_up_no_other() {
    let router = router(npm(holding_left_pad()));
    let unanswered = format!("/npm/team/js/{UNANSWERED}");
    let waiting = [unanswered.as_str(); 20];

    let answers = tokio::select! {
        _ = get_at_once(&router, &waiting) => unreachable!("their upstream never answers"),
        answers = async {
            tokio::task::yield_now().await;
            get_at_once(&router, &["/npm/team/js/left-pad"]).await
        } => answers,
    };

    assert_eq!(answers[0].status, StatusCode::OK);
}

#[tokio::test]
async fn compresses_a_packument_for_a_client_that_takes_gzip() {
    let request = Request::get("/npm/team/js/left-pad")
        .header("host", "vauban.example")
        .header("authorization", format!("Bearer {TOKEN}"))
        .header("accept-encoding", "br, gzip")
        .body(Body::empty())
        .expect("a request");

    let response = router(npm(holding_left_pad()))
        .oneshot(request)
        .await
        .expect("an answer");

    assert_eq!(response.headers()[header::CONTENT_ENCODING], "gzip");
    let compressed = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body");
    let packument: serde_json::Value =
        serde_json::from_reader(flate2::read::GzDecoder::new(compressed.as_ref()))
            .expect("a packument");
    assert_eq!(packument["name"], "left-pad");
}

#[tokio::test]
async fn a_packument_holds_its_share_of_memory_until_its_client_has_read_it() {
    let memory = MemoryBudget::of(MIB);
    let used = || memory.samples()[1].value;
    let request = Request::get("/npm/team/js/left-pad")
        .header("host", "vauban.example")
        .header("authorization", format!("Bearer {TOKEN}"))
        .body(Body::empty())
        .expect("a request");

    let response = router(npm(holding_left_pad()).within(memory.clone()))
        .oneshot(request)
        .await
        .expect("an answer");
    assert!(used() > 0.0);

    to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body");
    assert_eq!(used(), 0.0);
}
