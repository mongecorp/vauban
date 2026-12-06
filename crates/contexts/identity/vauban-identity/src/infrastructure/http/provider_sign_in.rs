use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use utoipa::{IntoParams, ToSchema};
use vauban_identity_contract::{Audit, Authorisation};

use super::session::problem_type;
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

/// How the browser leaves for the provider.
#[derive(Deserialize, IntoParams)]
pub struct DepartureQuery {
    /// `login` asks the provider to sign the person in again, to prove the session afresh.
    #[param(inline)]
    prompt: Option<Prompt>,
}

#[derive(Deserialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Prompt {
    Login,
}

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
    params(DepartureQuery),
    responses(
        (status = 303, description = "To the provider's authorisation endpoint, with PKCE, a state and a nonce; \
         or, refused, to the login screen with the problem type",
         headers(("Location" = String, description = "The provider's authorisation URL, or `/login?problem=<problem type>`"),
                 ("Set-Cookie" = String, description = "The state, for five minutes: HttpOnly, Secure, SameSite=Lax")))
    )
)]
pub async fn depart<I: IdentityProvider, P, R: ProviderSignIns, S, X, Z, A>(
    State(api): Shared<I, P, R, S, X, Z, A>,
    Query(departure): Query<DepartureQuery>,
) -> Response {
    let is_reauthentication = departure.prompt == Some(Prompt::Login);
    match application::begin_provider_sign_in(&api.provider, &api.sign_ins, is_reauthentication)
        .await
    {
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
        (status = 303, description = "Signed in, to the application; or, refused, to the login screen with the \
         problem type. The state cookie is cleared either way",
         headers(("Location" = String, description = "The application, or `/login?problem=<problem type>`"),
                 ("Set-Cookie" = String, description = "The session cookie when signed in: HttpOnly, Secure, SameSite=Lax")))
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

/// Back to the login screen, carrying the problem type that names why.
fn refused(error: &ProviderSignInError) -> Response {
    tracing::info!(%error, "a sign-in through the identity provider was refused");
    let kind = match error {
        ProviderSignInError::Unknown => "provider-sign-in-unknown",
        ProviderSignInError::Provider(ProviderError::TokenRefused(_)) => "provider-token-refused",
        ProviderSignInError::Provider(ProviderError::Unreachable(_)) => "provider-unavailable",
        ProviderSignInError::SecondFactorMissing => "provider-second-factor-missing",
        ProviderSignInError::NameInvalid => "provider-name-invalid",
        ProviderSignInError::Inactive => "provider-principal-inactive",
        ProviderSignInError::NameTaken => "provider-name-taken",
        ProviderSignInError::Store(_) | ProviderSignInError::OwnCredentials(_) => {
            "identity-unavailable"
        }
    };
    see_other(&format!("/login?problem={}", problem_type(kind)), [])
}
