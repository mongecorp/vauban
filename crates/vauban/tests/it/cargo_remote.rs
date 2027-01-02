//! A remote Cargo repository, read by Cargo and filled from its upstream.

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::cargo_protocol::declaring;
use crate::served_registry::ServedRegistry;

const FIRST: &str = r#"{"name":"left-pad","vers":"1.0.0","deps":[],"cksum":"aa","features":{},"yanked":true,"pubtime":"2026-01-02T03:04:05Z"}
"#;
const PUBLISHED_SINCE: &str = r#"{"name":"left-pad","vers":"1.1.0","deps":[],"cksum":"bb","features":{},"yanked":false,"pubtime":"2026-02-03T04:05:06Z"}
"#;
const LEFT_PAD: &str = "/cargo/crates-io/le/ft/left-pad";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Serving {
    First,
    PublishedSince,
    Failing,
    Limiting,
}

/// What an upstream index serves, and what it was asked: each path, with the entity tag sent.
#[derive(Clone)]
struct Upstream {
    address: String,
    serving: Arc<Mutex<Serving>>,
    asked: Arc<Mutex<Vec<(String, String)>>>,
}

impl Upstream {
    async fn listening() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a local port");
        let upstream = Self {
            address: format!("http://{}", listener.local_addr().expect("a bound address")),
            serving: Arc::new(Mutex::new(Serving::First)),
            asked: Arc::default(),
        };
        let router = Router::new().fallback(answer).with_state(upstream.clone());
        tokio::spawn(async move { axum::serve(listener, router).await });
        upstream
    }

    fn serves(&self, serving: Serving) {
        *self.serving.lock().expect("the state is not poisoned") = serving;
    }

    fn asked(&self) -> Vec<(String, String)> {
        self.asked
            .lock()
            .expect("the record is not poisoned")
            .clone()
    }

    async fn mirrored(&self) -> ServedRegistry {
        declaring(&format!(
            "crates-io={};ecosystem=cargo;anonymous-read",
            self.address
        ))
        .await
    }
}

async fn answer(State(upstream): State<Upstream>, request: Request) -> Response {
    let path = request.uri().path().to_owned();
    let sent = request
        .headers()
        .get(header::IF_NONE_MATCH)
        .map_or("", |tag| tag.to_str().expect("a readable tag"))
        .to_owned();
    upstream
        .asked
        .lock()
        .expect("the record is not poisoned")
        .push((path.clone(), sent.clone()));
    let serving = *upstream.serving.lock().expect("the state is not poisoned");
    let (tag, content) = match serving {
        Serving::First => ("\"first\"", FIRST.to_owned()),
        Serving::PublishedSince => ("\"since\"", format!("{FIRST}{PUBLISHED_SINCE}")),
        Serving::Failing => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        Serving::Limiting => {
            return (StatusCode::TOO_MANY_REQUESTS, [(header::RETRY_AFTER, "7")]).into_response();
        }
    };
    match (path.as_str(), sent == tag) {
        ("/le/ft/left-pad", true) => StatusCode::NOT_MODIFIED.into_response(),
        ("/le/ft/left-pad", false) => ([(header::ETAG, tag)], content).into_response(),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Makes what `registry` keeps of its upstream's index an hour old.
async fn an_hour_later(registry: &ServedRegistry) {
    registry
        .database
        .as_superuser(
            "UPDATE vauban.upstream_index_file SET asked_at = asked_at - interval '1 hour'",
        )
        .await;
}

fn asked_left_pad(tag: &str) -> (String, String) {
    ("/le/ft/left-pad".to_owned(), tag.to_owned())
}

#[tokio::test(flavor = "multi_thread")]
async fn serves_a_crate_s_index_lines_as_its_upstream_wrote_them_asked_once() {
    let upstream = Upstream::listening().await;
    let registry = upstream.mirrored().await;

    let read = [LEFT_PAD, LEFT_PAD]
        .map(|path| registry.reads_anonymously(path))
        .map(|answer| (answer.status, answer.body));

    assert_eq!(read, [(200, FIRST.to_owned()), (200, FIRST.to_owned())]);
    assert_eq!(upstream.asked(), [asked_left_pad("")]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_holds_the_current_index_file_is_sent_nothing_again() {
    let upstream = Upstream::listening().await;
    let registry = upstream.mirrored().await;
    let held = registry
        .reads_anonymously(LEFT_PAD)
        .header("etag")
        .to_owned();

    let as_a_compressing_proxy_sends_it = format!("W/{held}");
    let answered = [&held, &as_a_compressing_proxy_sends_it]
        .map(|held| registry.reads_sending(&format!("If-None-Match: {held}"), LEFT_PAD))
        .map(|answer| (answer.status, answer.body));

    assert_eq!(answered, [(304, String::new()), (304, String::new())]);
}

#[tokio::test(flavor = "multi_thread")]
async fn answers_not_found_for_a_crate_its_upstream_does_not_know() {
    let upstream = Upstream::listening().await;
    let registry = upstream.mirrored().await;

    let answer = registry.reads_anonymously("/cargo/crates-io/ri/gh/right-pad");

    assert_eq!(answer.status, 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn asks_its_upstream_for_no_path_that_is_no_crate_s_index_file() {
    let upstream = Upstream::listening().await;
    let registry = upstream.mirrored().await;

    let answered = [
        "le/ft/right-pad",
        "Le/ft/Left-pad",
        "le/ft/..%2fleft-pad",
        "left-pad",
    ]
    .map(|path| {
        registry
            .reads_anonymously(&format!("/cargo/crates-io/{path}"))
            .status
    });

    assert_eq!((answered, upstream.asked()), ([404; 4], Vec::new()));
}

#[tokio::test(flavor = "multi_thread")]
async fn serves_a_version_published_since_once_what_it_kept_is_no_longer_fresh() {
    let upstream = Upstream::listening().await;
    let registry = upstream.mirrored().await;
    registry.reads_anonymously(LEFT_PAD);
    upstream.serves(Serving::PublishedSince);

    let fresh = registry.reads_anonymously(LEFT_PAD).body;
    an_hour_later(&registry).await;
    let read_again = registry.reads_anonymously(LEFT_PAD).body;

    assert_eq!(
        [fresh, read_again],
        [FIRST.to_owned(), format!("{FIRST}{PUBLISHED_SINCE}")]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn asks_again_only_for_what_changed_and_no_more_while_it_is_fresh() {
    let upstream = Upstream::listening().await;
    let registry = upstream.mirrored().await;
    registry.reads_anonymously(LEFT_PAD);
    an_hour_later(&registry).await;

    let read = [LEFT_PAD, LEFT_PAD].map(|path| registry.reads_anonymously(path).body);

    assert_eq!(read, [FIRST, FIRST]);
    assert_eq!(
        upstream.asked(),
        [asked_left_pad(""), asked_left_pad("\"first\"")]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn serves_what_it_kept_when_its_upstream_fails_and_asks_it_once() {
    let upstream = Upstream::listening().await;
    let registry = upstream.mirrored().await;
    registry.reads_anonymously(LEFT_PAD);
    an_hour_later(&registry).await;
    upstream.serves(Serving::Failing);

    let read = [LEFT_PAD, LEFT_PAD].map(|path| registry.reads_anonymously(path).body);

    assert_eq!(
        (read, upstream.asked().len()),
        ([FIRST.to_owned(), FIRST.to_owned()], 2)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn tells_an_upstream_that_fails_from_one_that_limits_requests_and_for_how_long() {
    let upstream = Upstream::listening().await;
    let registry = upstream.mirrored().await;

    let answered = [Serving::Failing, Serving::Limiting].map(|serving| {
        upstream.serves(serving);
        let answer = registry.reads_anonymously(LEFT_PAD);
        (answer.status, answer.header("retry-after").to_owned())
    });

    assert_eq!(answered, [(502, String::new()), (503, "7".to_owned())]);
}
