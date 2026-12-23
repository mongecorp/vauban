//! `/v2/token`: the distribution protocol's token endpoint, answering the bearer challenge.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Serialize;
use vauban_identity_contract::PrincipalId;

use super::RegistryTokenApi;
use super::never_stored::never_stored;
use crate::application::{self, ExchangeAttempt, ExchangeError, SignInThrottle, Tokens};
use crate::infrastructure::registry_token::BEARER_LIFETIME;

pub const PATH: &str = "/v2/token";

/// What a registry client is given: the bearer token, under both names clients read.
#[derive(Serialize)]
struct Issued {
    token: String,
    access_token: String,
    expires_in: u64,
}

fn issued(token: String) -> Response {
    never_stored(Json(Issued {
        access_token: token.clone(),
        token,
        expires_in: BEARER_LIFETIME.as_secs(),
    }))
}

/// The distribution specification's error envelope.
fn error(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(serde_json::json!({ "errors": [{ "code": code, "message": message }] })),
    )
        .into_response()
}

fn basic(headers: &HeaderMap) -> Option<(String, String)> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let encoded = value.strip_prefix("Basic ")?;
    let decoded = String::from_utf8(STANDARD.decode(encoded.trim()).ok()?).ok()?;
    let (name, secret) = decoded.split_once(':')?;
    Some((name.to_owned(), secret.to_owned()))
}

/// Exchanges the Vauban token sent as the Basic password for a bearer token; without
/// credentials, answers an anonymous one.
pub async fn issue<K: Tokens, T: SignInThrottle>(
    State(api): State<Arc<RegistryTokenApi<K, T>>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if !headers.contains_key(header::AUTHORIZATION) {
        return issued(api.keys.issue(PrincipalId::ANONYMOUS, None));
    }
    let Some((name, secret)) = basic(&headers) else {
        return refused();
    };
    let attempt = ExchangeAttempt {
        name: &name,
        secret: &secret,
        address: api.proxies.client(peer.ip(), &headers),
    };
    match application::exchange_token(&api.tokens, &api.throttle, attempt).await {
        Ok(live) => issued(api.keys.issue(live.owner, Some(live.id))),
        Err(ExchangeError::Refused) => refused(),
        Err(ExchangeError::Throttled(wait)) => throttled(wait),
        Err(ExchangeError::Store(_)) => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "UNAVAILABLE",
            "signing in is unavailable for now",
        ),
    }
}

fn refused() -> Response {
    error(
        StatusCode::UNAUTHORIZED,
        "UNAUTHORIZED",
        "the name or the token is not right",
    )
}

fn throttled(wait: Duration) -> Response {
    let seconds = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
    let mut answer = error(
        StatusCode::TOO_MANY_REQUESTS,
        "TOOMANYREQUESTS",
        "too many attempts; wait before trying again",
    );
    answer.headers_mut().insert(
        header::RETRY_AFTER,
        seconds
            .to_string()
            .parse()
            .expect("digits are a header value"),
    );
    answer
}
