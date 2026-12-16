//! Whoever administers the install, and how a refused or unanswerable request is told so: shared
//! by the routes assembled here.

use std::future::Future;

use axum::Json;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use utoipa::ToSchema;
use vauban_identity_contract::{Action, Authorisation, Caller, Outcome, Resource, Sessions};

/// Who may read how the install is operated: whoever administers it.
pub trait InstallAdministration: Send + Sync {
    fn is_administering(
        &self,
        caller: &Caller,
    ) -> impl Future<Output = Result<bool, AdministrationUndecidable>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("whether the caller administers the install cannot be decided: {0}")]
pub struct AdministrationUndecidable(#[source] pub(crate) Box<dyn std::error::Error + Send + Sync>);

/// Who administers the install, as the authorisation port decides, within what the caller's
/// credential reaches.
pub struct AuthorisedAdministration<A> {
    authorisation: A,
}

impl<A> AuthorisedAdministration<A> {
    pub fn new(authorisation: A) -> Self {
        Self { authorisation }
    }
}

impl<A: Authorisation> InstallAdministration for AuthorisedAdministration<A> {
    async fn is_administering(&self, caller: &Caller) -> Result<bool, AdministrationUndecidable> {
        if !caller.reaches(Action::Administer, Resource::install()) {
            return Ok(false);
        }
        let decision = self
            .authorisation
            .check(caller.principal(), Action::Administer, Resource::install())
            .await
            .map_err(|error| AdministrationUndecidable(Box::new(error)))?;
        Ok(decision.outcome() == Outcome::Permitted)
    }
}

/// An RFC 9457 problem: a stable `type`, and a `detail` a person can read.
#[derive(Debug, Serialize, ToSchema)]
pub struct Problem {
    #[serde(rename = "type")]
    #[schema(example = "urn:vauban:problem:session-required")]
    pub kind: String,
    pub detail: &'static str,
    pub status: u16,
}

/// The caller a live session names; none without one, and an error when identity cannot say.
pub(crate) async fn caller(
    sessions: &impl Sessions,
    headers: &HeaderMap,
) -> Result<Option<Caller>, ()> {
    let Some(cookies) = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
    else {
        return Ok(None);
    };
    sessions.caller(cookies).await.map_err(|_| ())
}

pub(crate) fn problem(status: StatusCode, kind: &'static str, detail: &'static str) -> Response {
    let body = Problem {
        kind: kind.to_owned(),
        detail,
        status: status.as_u16(),
    };
    (
        status,
        [(header::CONTENT_TYPE, "application/problem+json")],
        Json(body),
    )
        .into_response()
}
