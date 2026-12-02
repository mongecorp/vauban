//! `/api/session`: the web session the SPA signs in to (SAD §4.6.4, VADR-024).

mod client_address;
mod cookie;
mod invitations;
mod registry_token;
mod same_origin;
mod session;
mod tokens;

use std::sync::Arc;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware;
use axum::routing::{delete, get, post};
use utoipa::OpenApi;
use vauban_identity_contract::{Audit, Authorisation};

pub use client_address::{InvalidTrustedProxy, TrustedProxies};
pub use invitations::{
    AcceptInvitation, InvitationView, InvitationsView, Invite, IssuedInvitationView,
    WeakPasswordProblem,
};
pub use session::{Affordance, Problem, SessionAffordances, SessionPrincipal, SessionView, SignIn};
pub use tokens::{
    CreateServiceAccount, MintToken, MintedTokenView, ScopeAction, ScopeEntry, ServiceAccountView,
    ServiceAccountsView, TokenView, TokensView,
};

use crate::application::{
    Invitations, Passwords, Principals, RepositoryDirectory, Sessions, SignInThrottle, Tokens,
};
use crate::domain::SessionLifetime;
use crate::infrastructure::registry_token::SigningKeys;

/// What the session routes need: where principals, sessions and attempts are kept, how long a
/// session lives, and which proxies name the client.
pub struct SessionApi<P, S, H, T> {
    principals: P,
    sessions: S,
    passwords: H,
    throttle: T,
    lifetime: SessionLifetime,
    proxies: TrustedProxies,
}

impl<P, S, H, T> SessionApi<P, S, H, T> {
    pub fn new(
        principals: P,
        sessions: S,
        passwords: H,
        throttle: T,
        lifetime: SessionLifetime,
        proxies: TrustedProxies,
    ) -> Self {
        Self {
            principals,
            sessions,
            passwords,
            throttle,
            lifetime,
            proxies,
        }
    }
}

/// Bytes of request body a session route reads: a name and a password, with room to spare.
const SIGN_IN_BODY_LIMIT: usize = 8 * 1024;

/// The session routes. The server must be run with `ConnectInfo<SocketAddr>`, which sign-in
/// throttles by.
pub fn router<P, S, H, T>(api: SessionApi<P, S, H, T>) -> Router
where
    P: Principals + 'static,
    S: Sessions + 'static,
    H: Passwords + 'static,
    T: SignInThrottle + 'static,
{
    Router::new()
        .route(
            session::PATH,
            post(session::sign_in::<P, S, H, T>)
                .get(session::read::<P, S, H, T>)
                .delete(session::sign_out::<P, S, H, T>),
        )
        .layer(DefaultBodyLimit::max(SIGN_IN_BODY_LIMIT))
        .layer(middleware::from_fn(same_origin::refuse_another_origin))
        .with_state(Arc::new(api))
}

/// What `/v2/token` needs: where tokens and attempts are kept, the signing keys, and which
/// proxies name the client.
pub struct RegistryTokenApi<K, T> {
    tokens: K,
    throttle: T,
    keys: SigningKeys,
    proxies: TrustedProxies,
}

impl<K, T> RegistryTokenApi<K, T> {
    pub fn new(tokens: K, throttle: T, keys: SigningKeys, proxies: TrustedProxies) -> Self {
        Self {
            tokens,
            throttle,
            keys,
            proxies,
        }
    }
}

/// `/v2/token`. The server must be run with `ConnectInfo<SocketAddr>`, which exchange throttles
/// by. It takes no cookie, so no same-origin check applies.
pub fn registry_token_router<K, T>(api: RegistryTokenApi<K, T>) -> Router
where
    K: Tokens + 'static,
    T: SignInThrottle + 'static,
{
    Router::new()
        .route(registry_token::PATH, get(registry_token::issue::<K, T>))
        .with_state(Arc::new(api))
}

/// What the token routes need: whose session asks, where principals and tokens are kept, who
/// administers the install, and which repositories a scope may name.
pub struct TokensApi<S, P, K, Z, D> {
    sessions: S,
    lifetime: SessionLifetime,
    principals: P,
    tokens: K,
    authorisation: Z,
    directory: D,
}

impl<S, P, K, Z, D> TokensApi<S, P, K, Z, D> {
    pub fn new(
        sessions: S,
        lifetime: SessionLifetime,
        principals: P,
        tokens: K,
        authorisation: Z,
        directory: D,
    ) -> Self {
        Self {
            sessions,
            lifetime,
            principals,
            tokens,
            authorisation,
            directory,
        }
    }
}

/// The token and service account routes, for a signed-in principal.
pub fn tokens_router<S, P, K, Z, D>(api: TokensApi<S, P, K, Z, D>) -> Router
where
    S: Sessions + 'static,
    P: Principals + 'static,
    K: Tokens + 'static,
    Z: Authorisation + 'static,
    D: RepositoryDirectory + 'static,
{
    Router::new()
        .route(
            tokens::TOKENS,
            get(tokens::list::<S, P, K, Z, D>).post(tokens::mint::<S, P, K, Z, D>),
        )
        .route(tokens::TOKEN, delete(tokens::revoke::<S, P, K, Z, D>))
        .route(
            tokens::SERVICE_ACCOUNTS,
            get(tokens::list_service_accounts::<S, P, K, Z, D>)
                .post(tokens::create_service_account::<S, P, K, Z, D>),
        )
        .route(
            tokens::SERVICE_TOKENS,
            get(tokens::list_service_tokens::<S, P, K, Z, D>)
                .post(tokens::mint_service_token::<S, P, K, Z, D>),
        )
        .route(
            tokens::SERVICE_TOKEN,
            delete(tokens::revoke_service_token::<S, P, K, Z, D>),
        )
        .layer(DefaultBodyLimit::max(TOKEN_BODY_LIMIT))
        .layer(middleware::from_fn(same_origin::refuse_another_origin))
        .with_state(Arc::new(api))
}

/// Bytes of request body a token route reads: a name, an expiry and a scope.
const TOKEN_BODY_LIMIT: usize = 64 * 1024;

/// What the invitation routes need: whose session asks, where invitations, sessions and
/// attempts are kept, who administers the install, where events are recorded, and which proxies
/// name the client.
pub struct InvitationsApi<S, I, H, T, Z, A> {
    sessions: S,
    lifetime: SessionLifetime,
    invitations: I,
    passwords: H,
    throttle: T,
    authorisation: Z,
    audit: A,
    proxies: TrustedProxies,
}

impl<S, I, H, T, Z, A> InvitationsApi<S, I, H, T, Z, A> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        sessions: S,
        lifetime: SessionLifetime,
        invitations: I,
        passwords: H,
        throttle: T,
        authorisation: Z,
        audit: A,
        proxies: TrustedProxies,
    ) -> Self {
        Self {
            sessions,
            lifetime,
            invitations,
            passwords,
            throttle,
            authorisation,
            audit,
            proxies,
        }
    }
}

/// The invitation routes. The server must be run with `ConnectInfo<SocketAddr>`, which
/// acceptance throttles by.
pub fn invitations_router<S, I, H, T, Z, A>(api: InvitationsApi<S, I, H, T, Z, A>) -> Router
where
    S: Sessions + 'static,
    I: Invitations + 'static,
    H: Passwords + 'static,
    T: SignInThrottle + 'static,
    Z: Authorisation + 'static,
    A: Audit + 'static,
{
    Router::new()
        .route(
            invitations::INVITATIONS,
            get(invitations::list::<S, I, H, T, Z, A>)
                .post(invitations::invite::<S, I, H, T, Z, A>),
        )
        .route(
            invitations::INVITATION,
            delete(invitations::withdraw::<S, I, H, T, Z, A>),
        )
        .route(
            invitations::ACCEPTANCES,
            post(invitations::accept::<S, I, H, T, Z, A>),
        )
        .layer(DefaultBodyLimit::max(SIGN_IN_BODY_LIMIT))
        .layer(middleware::from_fn(same_origin::refuse_another_origin))
        .with_state(Arc::new(api))
}

#[derive(OpenApi)]
#[openapi(
    paths(
        session::sign_in,
        session::read,
        session::sign_out,
        tokens::list,
        tokens::mint,
        tokens::revoke,
        tokens::list_service_accounts,
        tokens::create_service_account,
        tokens::list_service_tokens,
        tokens::mint_service_token,
        tokens::revoke_service_token,
        invitations::invite,
        invitations::list,
        invitations::withdraw,
        invitations::accept
    ),
    tags(
        (name = "session", description = "Signing in to the web interface, and out of it."),
        (name = "tokens", description = "What registry clients sign in with, and the service accounts that hold them."),
        (name = "invitations", description = "Joining by an administrator's invitation.")
    )
)]
struct SessionDocument;

/// The session routes as the API document describes them.
pub fn openapi() -> utoipa::openapi::OpenApi {
    SessionDocument::openapi()
}
