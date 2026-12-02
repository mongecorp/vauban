use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use utoipa::IntoParams;
use vauban_identity_contract::{Audit, Authorisation};

use super::session::Problem;
use super::{ProviderSignInApi, cookie};
use crate::application::{
    self, IdentityProvider, OwnCredentials, ProviderError, ProviderPrincipals, ProviderReturn,
    ProviderSignInError, ProviderSignInStores, ProviderSignIns, SecondFactorPolicy, Sessions,
};
use crate::domain::PROVIDER_SIGN_IN_LIFETIME;

pub const PATH: &str = "/api/session/provider";
pub const CALLBACK: &str = "/api/session/provider/callback";

/// `__Host-`, like the session's: it carries the `state` this browser left with.
const COOKIE: &str = "__Host-vauban_provider_sign_in";

type Shared<I, P, R, S, X, Z, A> = State<Arc<ProviderSignInApi<I, P, R, S, X, Z, A>>>;

/// What the provider sends the browser back with.
#[derive(Deserialize, IntoParams)]
pub struct ProviderAnswer {
    code: Option<String>,
    state: Option<String>,
}

fn state_cookie(state: &str) -> HeaderValue {
    attributes(state, PROVIDER_SIGN_IN_LIFETIME.as_secs())
}

fn cleared_state_cookie() -> HeaderValue {
    attributes("", 0)
}

fn attributes(value: &str, max_age: u64) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{COOKIE}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={max_age}"
    ))
    .expect("a cookie of base64url and fixed attributes is a valid header")
}

fn state_of(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == COOKIE)
        .map(|(_, value)| value)
}

fn see_other(location: &str, cookies: impl IntoIterator<Item = HeaderValue>) -> Response {
    let mut response = (
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION, location.to_owned()),
            (header::CACHE_CONTROL, "no-store".to_owned()),
        ],
    )
        .into_response();
    for cookie in cookies {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
    response
}

/// Sends the browser to the identity provider to sign in.
#[utoipa::path(
    get,
    path = PATH,
    tag = "session",
    responses(
        (status = 303, description = "To the provider's authorisation endpoint, with PKCE, a state and a nonce",
         headers(("Location" = String, description = "The provider's authorisation URL"),
                 ("Set-Cookie" = String, description = "The state, for five minutes: HttpOnly, Secure, SameSite=Lax"))),
        (status = 502, description = "The provider could not be reached", body = Problem,
         content_type = "application/problem+json"),
        (status = 503, description = "Signing in is unavailable", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn depart<I: IdentityProvider, P, R: ProviderSignIns, S, X, Z, A>(
    State(api): Shared<I, P, R, S, X, Z, A>,
) -> Response {
    match application::begin_provider_sign_in(&api.provider, &api.sign_ins).await {
        Ok((sign_in, url)) => see_other(&url, [state_cookie(&sign_in.state)]),
        Err(error) => refused(&error),
    }
}

/// Completes a sign-in the provider sent the browser back from, with a session as a password
/// opens one; no provider token is answered or kept.
#[utoipa::path(
    get,
    path = CALLBACK,
    tag = "session",
    params(ProviderAnswer),
    responses(
        (status = 303, description = "Signed in, to the application; the state cookie is cleared",
         headers(("Location" = String, description = "The application"),
                 ("Set-Cookie" = String, description = "The session cookie: HttpOnly, Secure, SameSite=Lax"))),
        (status = 401, description = "No sign-in awaits this return, or the provider's ID token was refused",
         body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "The provider asserted no second factor the install requires, offered no valid name, or names a principal not active",
         body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Another principal holds the name the provider offered", body = Problem,
         content_type = "application/problem+json"),
        (status = 502, description = "The provider could not be reached", body = Problem,
         content_type = "application/problem+json"),
        (status = 503, description = "Signing in is unavailable", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn callback<
    I: IdentityProvider,
    P: ProviderPrincipals,
    R: ProviderSignIns,
    S: Sessions,
    X: SecondFactorPolicy,
    Z: Authorisation,
    A: Audit,
>(
    State(api): Shared<I, P, R, S, X, Z, A>,
    headers: HeaderMap,
    Query(answer): Query<ProviderAnswer>,
) -> Response {
    let returned = ProviderReturn {
        cookie_state: state_of(&headers),
        state: answer.state.as_deref().unwrap_or_default(),
        code: answer.code.as_deref().unwrap_or_default(),
    };
    let completed = application::complete_provider_sign_in(
        &api.provider,
        ProviderSignInStores {
            principals: &api.principals,
            sign_ins: &api.sign_ins,
            sessions: &api.sessions,
            policy: &api.policy,
        },
        &OwnCredentials {
            authorisation: &api.authorisation,
            audit: &api.audit,
        },
        api.required_context.as_deref(),
        returned,
    )
    .await;
    let mut response = match completed {
        Ok(signed_in) => see_other("/", [cookie::set(&signed_in.secret)]),
        Err(error) => refused(&error),
    };
    response
        .headers_mut()
        .append(header::SET_COOKIE, cleared_state_cookie());
    response
}

fn refused(error: &ProviderSignInError) -> Response {
    tracing::info!(%error, "a sign-in through the identity provider was refused");
    let problem = match error {
        ProviderSignInError::Unknown => Problem::new(
            StatusCode::UNAUTHORIZED,
            "provider-sign-in-unknown",
            "This sign-in has ended or was never started here. Sign in again.",
        ),
        ProviderSignInError::Provider(ProviderError::TokenRefused(_)) => Problem::new(
            StatusCode::UNAUTHORIZED,
            "provider-token-refused",
            "The identity provider's answer could not be verified.",
        ),
        ProviderSignInError::Provider(ProviderError::Unreachable(_)) => Problem::new(
            StatusCode::BAD_GATEWAY,
            "provider-unavailable",
            "The identity provider could not be reached. Try again in a moment.",
        ),
        ProviderSignInError::SecondFactorMissing => Problem::new(
            StatusCode::FORBIDDEN,
            "provider-second-factor-missing",
            "This install requires a second factor, and the identity provider did not say you \
             used one. Sign in at the provider with a second factor.",
        ),
        ProviderSignInError::NameInvalid => Problem::new(
            StatusCode::FORBIDDEN,
            "provider-name-invalid",
            "The identity provider gave no name Vauban can use: lowercase letters, digits, `.`, \
             `_` or `-`. Ask an administrator.",
        ),
        ProviderSignInError::Inactive => Problem::new(
            StatusCode::FORBIDDEN,
            "provider-principal-inactive",
            "This account is not active. Ask an administrator.",
        ),
        ProviderSignInError::NameTaken => Problem::new(
            StatusCode::CONFLICT,
            "provider-name-taken",
            "Another account holds the name the identity provider gave. Ask an administrator.",
        ),
        ProviderSignInError::Store(_) | ProviderSignInError::OwnCredentials(_) => {
            Problem::unavailable()
        }
    };
    problem.into_response()
}
