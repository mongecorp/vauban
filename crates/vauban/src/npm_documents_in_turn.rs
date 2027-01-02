//! npm documents wait for each other before they wait for anyone else: an install asks for hundreds
//! at once, each long to assemble, and would leave no place to what is answered at once.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Request, State};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::Response;
use tokio::sync::Semaphore;
use vauban_ecosystem::infrastructure::http::npm;

use super::reads_in_time::answered_in_time;

/// What sets apart, in npm's own paths, all that is no document: a tarball, a tag, an audit.
const NO_DOCUMENT: &str = "/-/";

/// `app`, asked for at most `at_once` npm documents at once. The others wait outside of it, as long
/// as a read may take in all.
pub fn asking_npm_documents_in_turn(app: Router, at_once: usize) -> Router {
    app.layer(from_fn_with_state(
        Arc::new(Semaphore::new(at_once)),
        in_turn,
    ))
}

async fn in_turn(State(turns): State<Arc<Semaphore>>, request: Request, next: Next) -> Response {
    if !is_for_an_npm_document(&request) {
        return next.run(request).await;
    }
    let path = request.uri().path().to_owned();
    answered_in_time(&path, async {
        let _turn = turns.acquire().await;
        next.run(request).await
    })
    .await
}

fn is_for_an_npm_document(request: &Request) -> bool {
    let below_npm = request.uri().path().strip_prefix(npm::PREFIX);
    request.method().is_safe()
        && below_npm.is_some_and(|path| path.starts_with('/') && !path.contains(NO_DOCUMENT))
}
