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
use vauban_long_reads::stopped;

use crate::administration::{InstallAdministration, Problem, caller, problem};
use crate::frame::{FrameState, GettingStartedSteps};
use crate::overview::{OUTBOX_AGE_THRESHOLD, OverviewSignal, OverviewState};

pub const GETTING_STARTED: &str = "/api/getting-started";

/// Each Get started step, and where a registry client pushes to.
#[derive(Debug, Serialize, ToSchema)]
pub struct GettingStartedView {
    pub steps: GettingStartedSteps,
    /// Where a registry client logs in and pushes, from the install's public URL; null when it
    /// names none.
    #[schema(example = "vauban.example")]
    pub registry: Option<String>,
    /// How far behind event delivery is, which composes what is pushed: the overview's signal.
    pub outbox: OverviewSignal,
}

pub(crate) struct GettingStartedApi<F, O, S, A> {
    state: F,
    delivery: O,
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
pub(crate) async fn read<F: FrameState, O: OverviewState, S: Sessions, A: InstallAdministration>(
    State(api): State<Arc<GettingStartedApi<F, O, S, A>>>,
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
    let attention = match api.state.attention().await {
        Ok(attention) => attention,
        Err(error) => return stopped(&error).unwrap_or_else(unavailable),
    };
    let health = match api.delivery.health().await {
        Ok(health) => health,
        Err(error) => return stopped(&error).unwrap_or_else(unavailable),
    };
    Json(GettingStartedView {
        steps: attention.steps,
        registry: api.registry.clone(),
        outbox: OverviewSignal::against(Some(health.outbox_age), OUTBOX_AGE_THRESHOLD),
    })
    .into_response()
}

fn unavailable() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:vauban:problem:getting-started-unavailable",
        "Get started cannot be read for now.",
    )
}

/// The route Get started is read by, answering what the composition root was given.
pub fn getting_started_router<F, O, S, A>(
    state: F,
    delivery: O,
    registry: Option<String>,
    sessions: S,
    administration: A,
) -> Router
where
    F: FrameState + 'static,
    O: OverviewState + 'static,
    S: Sessions + 'static,
    A: InstallAdministration + 'static,
{
    Router::new()
        .route(GETTING_STARTED, get(read::<F, O, S, A>))
        .with_state(Arc::new(GettingStartedApi {
            state,
            delivery,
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
    use std::time::Duration;

    use crate::administration::AdministrationUndecidable;
    use crate::frame::{Attention, FrameStateUnavailable};
    use crate::overview::{
        OverviewState, OverviewStateUnavailable, PlatformChanges, PlatformHealth,
    };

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

    struct Delivery(Duration);

    impl OverviewState for Delivery {
        async fn health(&self) -> Result<PlatformHealth, OverviewStateUnavailable> {
            Ok(PlatformHealth {
                feed_age: None,
                feed_age_threshold: Duration::from_secs(24 * 60 * 60),
                outbox_age: self.0,
                parked_deliveries: 0,
                unevaluated_pulls: 0,
                first_unevaluated_pull_age: None,
                unavailable_pulls: 0,
                first_unavailable_pull_age: None,
            })
        }

        async fn changes_within(
            &self,
            _: Duration,
        ) -> Result<PlatformChanges, OverviewStateUnavailable> {
            unreachable!("Get started reads no changes")
        }
    }

    const KEEPING_UP: Duration = Duration::from_secs(30);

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
        get_while(state, Delivery(KEEPING_UP), is_administering, cookie).await
    }

    async fn get_while(
        state: Install,
        delivery: Delivery,
        is_administering: bool,
        cookie: Option<&str>,
    ) -> (StatusCode, Value) {
        let app = getting_started_router(
            state,
            delivery,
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
                "outbox": {
                    "ageSeconds": 30,
                    "thresholdSeconds": 900,
                    "isBreaching": false,
                },
            })
        );
    }

    #[tokio::test]
    async fn names_how_far_behind_event_delivery_is_past_its_threshold() {
        let (status, body) = get_while(
            Install(Some(PART_WAY)),
            Delivery(Duration::from_secs(25 * 60)),
            true,
            Some(SESSION),
        )
        .await;

        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["outbox"],
            json!({ "ageSeconds": 1500, "thresholdSeconds": 900, "isBreaching": true })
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
