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

/// The live token a client presented. Only a refusal is throttled, per name and per client
/// address as sign-in is: a token is a guessable secret too.
pub async fn exchange_token(
    tokens: &impl Tokens,
    throttle: &impl SignInThrottle,
    attempt: ExchangeAttempt<'_>,
) -> Result<LiveToken, ExchangeError> {
    if let Some(token) = presented_token(tokens, &attempt).await? {
        return Ok(token);
    }
    let name_key = ThrottleKey::for_name(attempt.name);
    if let Some(wait) = throttle.attempt(&name_key, &NAME_POLICY).await? {
        return Err(ExchangeError::Throttled(wait));
    }
    let address_key = ThrottleKey::for_address(attempt.address);
    if let Some(wait) = throttle.attempt(&address_key, &ADDRESS_POLICY).await? {
        throttle.refund(&name_key).await?;
        return Err(ExchangeError::Throttled(wait));
    }
    Err(ExchangeError::Refused)
}

/// The live token the attempt names, if its secret is one and its owner has the name given.
async fn presented_token(
    tokens: &impl Tokens,
    attempt: &ExchangeAttempt<'_>,
) -> Result<Option<LiveToken>, IdentityStoreError> {
    let Some(secret) = TokenSecret::from_text(attempt.secret) else {
        return Ok(None);
    };
    let Some(token) = tokens.live_by_secret(&secret.hash()).await? else {
        return Ok(None);
    };
    Ok((token.owner_name.to_string() == attempt.name).then_some(token))
}
