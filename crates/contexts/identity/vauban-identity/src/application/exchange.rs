use core::net::IpAddr;
use std::time::Duration;

use super::{IdentityStoreError, LiveToken, SignInThrottle, Tokens};
use crate::domain::{ADDRESS_POLICY, NAME_POLICY, ThrottleKey, TokenSecret};

/// A Vauban token as a registry client presents it: the owner's name, and the secret.
pub struct ExchangeAttempt<'a> {
    pub name: &'a str,
    pub secret: &'a str,
    pub address: IpAddr,
}

#[derive(Debug, thiserror::Error)]
pub enum ExchangeError {
    /// The same refusal for an unknown name, a wrong secret and a revoked or expired token.
    #[error("the name or the token is not right")]
    Refused,
    #[error("too many attempts; try again in {} seconds", .0.as_secs())]
    Throttled(Duration),
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
}

/// The live token a client presented, throttled per name and per client address as sign-in is
/// (SAD §4.6.5): a token is a guessable secret too.
pub async fn exchange_token(
    tokens: &impl Tokens,
    throttle: &impl SignInThrottle,
    attempt: ExchangeAttempt<'_>,
) -> Result<LiveToken, ExchangeError> {
    let name_key = ThrottleKey::for_name(attempt.name);
    let address_key = ThrottleKey::for_address(attempt.address);
    if let Some(wait) = throttle.attempt(&name_key, &NAME_POLICY).await? {
        return Err(ExchangeError::Throttled(wait));
    }
    if let Some(wait) = throttle.attempt(&address_key, &ADDRESS_POLICY).await? {
        throttle.refund(&name_key).await?;
        return Err(ExchangeError::Throttled(wait));
    }
    let Some(secret) = TokenSecret::from_text(attempt.secret) else {
        return Err(ExchangeError::Refused);
    };
    let Some(token) = tokens.live_by_secret(&secret.hash()).await? else {
        return Err(ExchangeError::Refused);
    };
    if token.owner_name.to_string() != attempt.name {
        return Err(ExchangeError::Refused);
    }
    throttle.forgive(&name_key).await?;
    throttle.refund(&address_key).await?;
    Ok(token)
}
