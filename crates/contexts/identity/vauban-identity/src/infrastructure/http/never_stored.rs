//! The answer, kept out of every cache: it shows a secret this once.

use axum::http::header;
use axum::response::{IntoResponse, Response};

pub(super) fn never_stored(answer: impl IntoResponse) -> Response {
    ([(header::CACHE_CONTROL, "no-store")], answer).into_response()
}
