use axum::Router;
use axum::middleware;

mod access;
mod audit;
mod audit_reading;
mod audit_tally;
mod basic_credentials;
mod breached_passwords;
mod decisions;
mod declared_grants;
mod fresh_proof;
mod invitations;
mod newcomers;
mod password_resets;
mod principals;
mod provider;
mod provider_sign_in;
mod reach;
mod registry_token;
mod second_factor;
mod second_factor_policy;
mod session;
mod sign_up;
mod support;
mod tokens;
mod unreachable;

/// The router as `serve` assembles it, behind what applies to every route it serves.
fn as_assembled(router: Router) -> Router {
    router.layer(middleware::from_fn(
        vauban_same_origin::refuse_another_origin,
    ))
}
