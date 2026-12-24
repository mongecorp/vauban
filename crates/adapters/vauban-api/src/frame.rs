//! `/api/frame`: what the frame shows around every screen. Assembled here from what the
//! composition root reads in each context's contract, as the home is.

use std::future::Future;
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

pub const FRAME: &str = "/api/frame";

/// Whether this install answers alone or federated with a core.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum FrameMode {
    Standalone,
}

/// How far the install has come through Get started.
#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
pub struct GettingStarted {
    #[schema(example = 3)]
    pub done: u8,
    #[schema(example = 5)]
    pub of: u8,
}

/// What the frame shows: the mode and the advisory set to everyone; to an install administrator,
/// what needs attention too, and Get started until every step is done.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FrameView {
    pub mode: FrameMode,
    #[schema(example = 42)]
    pub advisory_set: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub getting_started: Option<GettingStarted>,
    /// How many advisories are found in at least one artefact.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub findings: Option<u64>,
    /// How many waivers in force lapse within their notice.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expiring_waivers: Option<u64>,
}

/// Each Get started step, done once the install's state shows it.
#[derive(Debug, Clone, Copy, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GettingStartedSteps {
    pub is_repository_created: bool,
    pub is_artefact_pushed: bool,
    pub is_composition_reviewed: bool,
    pub is_policy_set: bool,
    pub is_enforcement_turned_on: bool,
}

/// What needs an install administrator's attention.
#[derive(Debug, Clone, Copy, Default)]
pub struct Attention {
    pub findings: u64,
    pub expiring_waivers: u64,
    pub steps: GettingStartedSteps,
}

/// What the frame reads from the contexts.
pub trait FrameState: Send + Sync {
    fn advisory_set(&self) -> impl Future<Output = Result<i64, FrameStateUnavailable>> + Send;

    fn attention(&self) -> impl Future<Output = Result<Attention, FrameStateUnavailable>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("what the frame shows cannot be read: {0}")]
pub struct FrameStateUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);

pub(crate) struct FrameApi<F, S, A> {
    state: F,
    sessions: S,
    administration: A,
}

/// What the frame shows around every screen, for the caller.
#[utoipa::path(
    get,
    path = FRAME,
    operation_id = "read_frame",
    tag = "operations",
    responses(
        (status = 200, description = "What the frame shows", body = FrameView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "What the frame shows cannot be read for now", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub(crate) async fn read<F: FrameState, S: Sessions, A: InstallAdministration>(
    State(api): State<Arc<FrameApi<F, S, A>>>,
    headers: HeaderMap,
) -> Response {
    let caller = match caller(&api.sessions, &headers).await {
        Ok(Some(caller)) => caller,
        Ok(None) => {
            return problem(
                StatusCode::UNAUTHORIZED,
                "urn:vauban:problem:session-required",
                "Sign in to see the frame.",
            );
        }
        Err(()) => return unavailable(),
    };
    let advisory_set = match api.state.advisory_set().await {
        Ok(advisory_set) => advisory_set,
        Err(error) => return stopped(&error).unwrap_or_else(unavailable),
    };
    let view = FrameView {
        mode: FrameMode::Standalone,
        advisory_set,
        getting_started: None,
        findings: None,
        expiring_waivers: None,
    };
    match api.administration.is_administering(&caller).await {
        Ok(false) => Json(view).into_response(),
        Ok(true) => match api.state.attention().await {
            Ok(attention) => Json(view.needing(attention)).into_response(),
            Err(error) => stopped(&error).unwrap_or_else(unavailable),
        },
        Err(_) => unavailable(),
    }
}

impl FrameView {
    fn needing(self, attention: Attention) -> Self {
        Self {
            getting_started: attention.steps.remaining(),
            findings: Some(attention.findings),
            expiring_waivers: Some(attention.expiring_waivers),
            ..self
        }
    }
}

impl GettingStartedSteps {
    /// How far Get started has come; none once every step is done.
    fn remaining(self) -> Option<GettingStarted> {
        let steps = [
            self.is_repository_created,
            self.is_artefact_pushed,
            self.is_composition_reviewed,
            self.is_policy_set,
            self.is_enforcement_turned_on,
        ];
        let done = steps.iter().filter(|&&is_done| is_done).count();
        (done < steps.len()).then_some(GettingStarted {
            done: u8::try_from(done).expect("Get started has five steps"),
            of: u8::try_from(steps.len()).expect("Get started has five steps"),
        })
    }
}

fn unavailable() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:vauban:problem:frame-unavailable",
        "What the frame shows cannot be read for now.",
    )
}

/// The route the frame is read by, answering what the composition root was given.
pub fn frame_router<F, S, A>(state: F, sessions: S, administration: A) -> Router
where
    F: FrameState + 'static,
    S: Sessions + 'static,
    A: InstallAdministration + 'static,
{
    Router::new()
        .route(FRAME, get(read::<F, S, A>))
        .with_state(Arc::new(FrameApi {
            state,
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
    use crate::administration::AdministrationUndecidable;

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

    struct Install(Option<Attention>);

    impl FrameState for Install {
        async fn advisory_set(&self) -> Result<i64, FrameStateUnavailable> {
            Ok(42)
        }

        async fn attention(&self) -> Result<Attention, FrameStateUnavailable> {
            self.0
                .ok_or_else(|| FrameStateUnavailable("the database is down".into()))
        }
    }

    const PART_WAY: GettingStartedSteps = GettingStartedSteps {
        is_repository_created: true,
        is_artefact_pushed: true,
        is_composition_reviewed: false,
        is_policy_set: true,
        is_enforcement_turned_on: false,
    };

    const EVERY_STEP: GettingStartedSteps = GettingStartedSteps {
        is_repository_created: true,
        is_artefact_pushed: true,
        is_composition_reviewed: true,
        is_policy_set: true,
        is_enforcement_turned_on: true,
    };

    fn needing(steps: GettingStartedSteps) -> Install {
        Install(Some(Attention {
            findings: 12,
            expiring_waivers: 3,
            steps,
        }))
    }

    async fn get(
        state: Install,
        is_administering: bool,
        cookie: Option<&str>,
    ) -> (StatusCode, Value) {
        let app = frame_router(state, Session, Administering(is_administering));
        let mut request = Request::get(FRAME);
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
    async fn shows_an_install_administrator_what_needs_attention_and_how_far_getting_started_has_come()
     {
        let (status, body) = get(needing(PART_WAY), true, Some(SESSION)).await;

        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body,
            json!({
                "mode": "standalone",
                "advisorySet": 42,
                "gettingStarted": { "done": 3, "of": 5 },
                "findings": 12,
                "expiringWaivers": 3,
            })
        );
    }

    #[tokio::test]
    async fn shows_getting_started_no_longer_once_every_step_is_done() {
        let (_, body) = get(needing(EVERY_STEP), true, Some(SESSION)).await;

        assert_eq!(body.get("gettingStarted"), None, "{body}");
        assert_eq!(body["findings"], 12);
    }

    #[tokio::test]
    async fn shows_anyone_else_only_the_mode_and_the_advisory_set() {
        let (status, body) = get(needing(PART_WAY), false, Some(SESSION)).await;

        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, json!({ "mode": "standalone", "advisorySet": 42 }));
    }

    #[tokio::test]
    async fn refuses_a_request_without_a_session() {
        let (status, body) = get(needing(PART_WAY), true, None).await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["type"], "urn:vauban:problem:session-required");
    }

    #[tokio::test]
    async fn says_the_frame_is_unavailable_when_what_needs_attention_cannot_be_read() {
        let (status, body) = get(Install(None), true, Some(SESSION)).await;

        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["type"], "urn:vauban:problem:frame-unavailable");
    }
}
