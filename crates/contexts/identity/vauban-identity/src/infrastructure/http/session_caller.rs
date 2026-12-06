//! Another context's `/api` route asks who its caller is, from the session cookie (D-38).

use axum::http::{HeaderMap, HeaderValue, header};
use vauban_identity_contract::{Caller, IdentityError, Sessions as CallerSessions};

use super::cookie;
use crate::application::{self, Sessions};
use crate::domain::SessionLifetime;

pub struct SessionCaller<S> {
    sessions: S,
    lifetime: SessionLifetime,
}

impl<S> SessionCaller<S> {
    pub fn new(sessions: S, lifetime: SessionLifetime) -> Self {
        Self { sessions, lifetime }
    }
}

impl<S: Sessions> CallerSessions for SessionCaller<S> {
    async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
        let Ok(value) = HeaderValue::from_str(cookie_header) else {
            return Ok(None);
        };
        let headers = HeaderMap::from_iter([(header::COOKIE, value)]);
        let Some(secret) = cookie::secret_of(&headers) else {
            return Ok(None);
        };
        let held = application::read_live_session(&self.sessions, self.lifetime, &secret)
            .await
            .map_err(|error| IdentityError::Unavailable(Box::new(error)))?;
        Ok(held.map(|held| Caller::unscoped(held.principal.id)))
    }
}
