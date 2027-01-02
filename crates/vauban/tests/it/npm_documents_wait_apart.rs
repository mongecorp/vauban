//! npm documents wait for each other, and leave their places to every other request.

#[path = "../../src/npm_documents_in_turn.rs"]
mod npm_documents_in_turn;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::routing::any;
use npm_documents_in_turn::asking_npm_documents_in_turn;
use tower::ServiceExt;

use crate::reads_answered_in_time::reads_in_time;

const HELD: &str = "/npm/team/js/held";

/// One npm document at once, [`HELD`] never answered.
fn one_document_at_once() -> Router {
    let app = Router::new()
        .route(HELD, any(std::future::pending::<StatusCode>))
        .fallback(any(StatusCode::OK));
    asking_npm_documents_in_turn(app, 1)
}

async fn asked(app: Router, method: Method, path: &str) -> StatusCode {
    let request = Request::builder().method(method).uri(path);
    let request = request.body(Body::empty()).expect("a request");
    let answer = app.oneshot(request).await;
    answer.expect("the router answers").status()
}

async fn holding_the_only_turn(app: &Router) -> tokio::task::JoinHandle<StatusCode> {
    let held = tokio::spawn(asked(app.clone(), Method::GET, HELD));
    tokio::task::yield_now().await;
    held
}

#[tokio::test(start_paused = true)]
async fn a_document_waits_while_as_many_as_are_asked_for_at_once_are_and_goes_on_once_one_ends() {
    let app = one_document_at_once();
    let held = holding_the_only_turn(&app).await;
    let waiting = tokio::spawn(asked(app, Method::GET, "/npm/team/js/@team%2fleft-pad"));
    tokio::task::yield_now().await;
    assert!(!waiting.is_finished());

    held.abort();

    assert_eq!(waiting.await.expect("it is answered"), StatusCode::OK);
}

#[tokio::test(start_paused = true)]
async fn a_document_is_refused_for_now_once_it_waited_as_long_as_a_read_may_take() {
    let app = one_document_at_once();
    let _held = holding_the_only_turn(&app).await;

    let refused = asked(app, Method::GET, "/npm/team/js/left-pad").await;

    assert_eq!(refused, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test(start_paused = true)]
async fn what_is_no_npm_document_never_waits_for_one() {
    let app = one_document_at_once();
    let _held = holding_the_only_turn(&app).await;

    for (method, path) in [
        (Method::GET, "/v2/token"),
        (Method::GET, "/v2/team/app/manifests/latest"),
        (Method::GET, "/maven/central/com/acme/app/1.0/app-1.0.jar"),
        (Method::GET, "/npm/team/js/left-pad/-/left-pad-1.0.0.tgz"),
        (Method::PUT, "/npm/team/js/left-pad"),
    ] {
        let answered = asked(app.clone(), method, path).await;
        assert_eq!(answered, StatusCode::OK, "{path}");
    }
}
