//! `/api/getting-started`: each Get started step, done once the install's state shows it, for an
//! install administrator. Assembled here from what the frame reads, as the frame is.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use utoipa::ToSchema;
use vauban_identity_contract::Sessions;

use crate::frame::{FrameState, GettingStartedSteps};
use crate::outbound_destinations::{InstallAdministration, Problem, caller, problem};

pub const GETTING_STARTED: &str = "/api/getting-started";

/// Each Get started step, and where a registry client pushes to.
#[derive(Debug, Serialize, ToSchema)]
pub struct GettingStartedView {
    pub steps: GettingStartedSteps,
    /// Where a registry client logs in and pushes, from the install's public URL; null when it
    /// names none.
    #[schema(example = "vauban.example")]
    pub registry: Option<String>,
}

pub(crate) struct GettingStartedApi<F, S, A> {
    state: F,
    registry: Option<String>,
    sessions: S,
    administration: A,
}

/// Each Get started step, done once the install's state shows it; only an install administrator
/// may read them.
#[utoipa::path(
    get,
    path = GETTING_STARTED,
    operation_id = "read_getting_started",
    tag = "operations",
    responses(
        (status = 200, description = "Each Get started step", body = GettingStartedView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "The caller does not administer the install", body = Problem,
         content_type = "application/problem+json"),
        (status = 503, description = "The steps cannot be read for now", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub(crate) async fn read<F: FrameState, S: Sessions, A: InstallAdministration>(
    State(api): State<Arc<GettingStartedApi<F, S, A>>>,
    headers: HeaderMap,
) -> Response {
    let caller = match caller(&api.sessions, &headers).await {
        Ok(Some(caller)) => caller,
        Ok(None) => {
            return problem(
                StatusCode::UNAUTHORIZED,
                "urn:vauban:problem:session-required",
                "Sign in to get started.",
            );
        }
        Err(()) => return unavailable(),
    };
    match api.administration.is_administering(&caller).await {
        Ok(true) => {}
        Ok(false) => {
            return problem(
                StatusCode::FORBIDDEN,
                "urn:vauban:problem:not-install-administrator",
                "Only an install administrator may do this.",
            );
        }
        Err(_) => return unavailable(),
    }
    match api.state.attention().await {
        Ok(attention) => Json(GettingStartedView {
            steps: attention.steps,
            registry: api.registry.clone(),
        })
        .into_response(),
        Err(_) => unavailable(),
    }
}

fn unavailable() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:vauban:problem:getting-started-unavailable",
        "Get started cannot be read for now.",
    )
}

/// The route Get started is read by, answering what the composition root was given.
pub fn getting_started_router<F, S, A>(
    state: F,
    registry: Option<String>,
    sessions: S,
    administration: A,
) -> Router
where
    F: FrameState + 'static,
    S: Sessions + 'static,
    A: InstallAdministration + 'static,
{
    Router::new()
        .route(GETTING_STARTED, get(read::<F, S, A>))
        .with_state(Arc::new(GettingStartedApi {
            state,
            registry,
            sessions,
            administration,
        }))
}

#[cfg(test)]
mod tests {
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode};
    use serde_json::{Value, json};
    use tower::ServiceExt;
    use vauban_identity_contract::{Caller, IdentityError, PrincipalId, Sessions};

    use super::*;
    use crate::frame::{Attention, FrameStateUnavailable};
    use crate::outbound_destinations::AdministrationUndecidable;

    const SESSION: &str = "vauban_session=a-live-session";

    struct Session;

    impl Sessions for Session {
        async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
            Ok((cookie_header == SESSION)
                .then(|| Caller::unscoped(PrincipalId::from_uuid(uuid::Uuid::from_u128(7)))))
        }
    }

    struct Administering(bool);

    impl InstallAdministration for Administering {
        async fn is_administering(&self, _: &Caller) -> Result<bool, AdministrationUndecidable> {
            Ok(self.0)
        }
    }

    struct Install(Option<GettingStartedSteps>);

    impl FrameState for Install {
        async fn advisory_set(&self) -> Result<i64, FrameStateUnavailable> {
            Ok(42)
        }

        async fn attention(&self) -> Result<Attention, FrameStateUnavailable> {
            let steps = self
                .0
                .ok_or_else(|| FrameStateUnavailable("the database is down".into()))?;
            Ok(Attention {
                findings: 12,
                expiring_waivers: 3,
                steps,
            })
        }
    }

    const PART_WAY: GettingStartedSteps = GettingStartedSteps {
        is_repository_created: true,
        is_artefact_pushed: true,
        is_composition_reviewed: false,
        is_policy_set: false,
        is_enforcement_turned_on: false,
    };

    async fn get(
        state: Install,
        is_administering: bool,
        cookie: Option<&str>,
    ) -> (StatusCode, Value) {
        let app = getting_started_router(
            state,
            Some("vauban.example".to_owned()),
            Session,
            Administering(is_administering),
        );
        let mut request = Request::get(GETTING_STARTED);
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

    #[tokio::test]
    async fn shows_an_install_administrator_each_step_and_where_to_push() {
        let (status, body) = get(Install(Some(PART_WAY)), true, Some(SESSION)).await;

        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body,
            json!({
                "steps": {
                    "isRepositoryCreated": true,
                    "isArtefactPushed": true,
                    "isCompositionReviewed": false,
                    "isPolicySet": false,
                    "isEnforcementTurnedOn": false,
                },
                "registry": "vauban.example",
            })
        );
    }

    #[tokio::test]
    async fn refuses_a_caller_who_does_not_administer_the_install() {
        let (status, body) = get(Install(Some(PART_WAY)), false, Some(SESSION)).await;

        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["type"], "urn:vauban:problem:not-install-administrator");
    }

    #[tokio::test]
    async fn refuses_a_request_without_a_session() {
        let (status, body) = get(Install(Some(PART_WAY)), true, None).await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["type"], "urn:vauban:problem:session-required");
    }

    #[tokio::test]
    async fn says_get_started_is_unavailable_when_the_steps_cannot_be_read() {
        let (status, body) = get(Install(None), true, Some(SESSION)).await;

        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            body["type"],
            "urn:vauban:problem:getting-started-unavailable"
        );
    }
}
