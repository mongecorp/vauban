//! What both operations routes are asked through: a session, and whether it administers.

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use serde_json::Value;
use tower::ServiceExt;
use uuid::Uuid;
use vauban_identity_contract::{Caller, IdentityError, PrincipalId, Sessions};
use vauban_storage::application::port::{AdministrationUndecidable, InstallAdministration};

pub const SESSION: &str = "vauban_session=a-live-session";

/// A live session names someone when the request carries [`SESSION`].
pub struct Session;

impl Sessions for Session {
    async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
        Ok((cookie_header == SESSION)
            .then(|| Caller::unscoped(PrincipalId::from_uuid(Uuid::from_u128(7)))))
    }
}

/// Administers the install when it is told to.
pub struct Administering(pub bool);

impl InstallAdministration for Administering {
    async fn is_administering(&self, _: &Caller) -> Result<bool, AdministrationUndecidable> {
        Ok(self.0)
    }
}

/// The status and JSON body `app` answers a GET of `path`.
pub async fn get(app: Router, path: &str, cookie: Option<&str>) -> (StatusCode, Value) {
    let mut request = Request::get(path);
    if let Some(cookie) = cookie {
        request = request.header("cookie", cookie);
    }
    let response = app
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}
