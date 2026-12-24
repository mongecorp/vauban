//! `/api/overview`: how the platform is working today. The health strip to everyone signed
//! in, and what changed to an install administrator; assembled here from what the composition
//! root reads in each context's contract, as the frame is.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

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

pub const OVERVIEW: &str = "/api/overview";

/// How far back the overview's changes reach: since yesterday.
pub const CHANGES_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);

/// The outbox age the chart alerts on.
pub(crate) const OUTBOX_AGE_THRESHOLD: Duration = Duration::from_secs(15 * 60);

/// The deliveries given up on tolerated before the signal breaches.
const PARKED_DELIVERIES_THRESHOLD: u64 = 0;

/// The pulls served without a verdict since yesterday tolerated before the signal breaches.
const UNEVALUATED_PULLS_THRESHOLD: u64 = 0;

/// The pulls refused since yesterday because policy could not be asked tolerated before the signal
/// breaches.
const UNAVAILABLE_PULLS_THRESHOLD: u64 = 0;

/// The correctness signals as the contexts read them.
#[derive(Debug, Clone, Copy)]
pub struct PlatformHealth {
    /// How old the advisories of the oldest feed are; none before the first sync.
    pub feed_age: Option<Duration>,
    /// The feed age the chart alerts past (`VaubanAdvisoryFeedStale`).
    pub feed_age_threshold: Duration,
    /// How long the event waiting longest for any subscriber has waited.
    pub outbox_age: Duration,
    /// The deliveries of events given up on after failing every retry, until someone releases them.
    pub parked_deliveries: u64,
    /// The pulls every replica served without a verdict since yesterday.
    pub unevaluated_pulls: u64,
    /// How long ago the first of them was served; none without one.
    pub first_unevaluated_pull_age: Option<Duration>,
    /// The pulls every replica refused since yesterday because policy could not be asked.
    pub unavailable_pulls: u64,
    /// How long ago the first of them was refused; none without one.
    pub first_unavailable_pull_age: Option<Duration>,
}

/// What changed within the window, and what needs attention soon.
#[derive(Debug, Clone, Copy)]
pub struct PlatformChanges {
    pub ingested: u64,
    pub composition_undetermined: u64,
    pub waivers_expiring: u64,
    /// Released artefacts an advisory set made non-compliant.
    pub became_non_compliant: u64,
    /// The newest advisory set that made one non-compliant.
    pub became_non_compliant_under: Option<i64>,
    pub promotions_refused: u64,
    /// The advisory set in force: 0 before the first.
    pub advisory_set: i64,
    /// Since it was committed; none before the first.
    pub advisory_set_age: Option<Duration>,
    /// The advisories that reached no holding before it.
    pub new_advisories: u64,
}

/// What the overview reads from the contexts.
pub trait OverviewState: Send + Sync {
    fn health(
        &self,
    ) -> impl Future<Output = Result<PlatformHealth, OverviewStateUnavailable>> + Send;

    fn changes_within(
        &self,
        window: Duration,
    ) -> impl Future<Output = Result<PlatformChanges, OverviewStateUnavailable>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("what the overview shows cannot be read: {0}")]
pub struct OverviewStateUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// A correctness signal against the threshold it is alerted at.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OverviewSignal {
    /// Null where there is nothing to measure yet, such as a feed that never synced.
    #[schema(example = 840)]
    pub age_seconds: Option<u64>,
    #[schema(example = 86400)]
    pub threshold_seconds: u64,
    pub is_breaching: bool,
}

/// A count against the threshold it is alerted at.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OverviewCount {
    pub count: u64,
    pub threshold: u64,
    pub is_breaching: bool,
}

/// The layer of the platform a breaching signal measures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub enum DegradedLayer {
    /// Advisories synced from the feeds.
    AdvisoryFeeds,
    /// The events `work` delivers, which compose and judge what is ingested.
    EventDelivery,
    /// The verdict a pull is judged by.
    PullEnforcement,
}

/// A layer degraded because its signal breaches, and for how long.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OverviewDegradation {
    pub layer: DegradedLayer,
    /// Null where it cannot be told, such as a feed that never synced or deliveries given up on.
    #[schema(example = 3600)]
    pub for_seconds: Option<u64>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OverviewHealth {
    pub feed: OverviewSignal,
    pub outbox: OverviewSignal,
    /// Deliveries of events given up on after failing every retry, which the outbox's age leaves
    /// out.
    pub parked_deliveries: OverviewCount,
    /// Pulls served without a verdict since yesterday, which bypassed enforcement.
    pub unevaluated_pulls: OverviewCount,
    /// Pulls refused since yesterday because policy could not be asked, each time a client asked. A
    /// replica that dies loses those of its last minute, or since the database went away.
    pub unavailable_pulls: OverviewCount,
    /// Each layer whose signal breaches, in the strip's order.
    pub degraded: Vec<OverviewDegradation>,
}

/// What changed since yesterday, and the waivers lapsing within their notice.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OverviewChanges {
    pub ingested: u64,
    pub composition_undetermined: u64,
    pub waivers_expiring: u64,
    /// Released artefacts an advisory set made non-compliant.
    pub became_non_compliant: u64,
    /// The newest advisory set that made one non-compliant, whose changes list them; absent when
    /// none did.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = 42)]
    pub became_non_compliant_under: Option<i64>,
    pub promotions_refused: u64,
    /// Absent when the advisory set in force was committed before yesterday.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_advisories: Option<OverviewNewAdvisories>,
}

/// The advisories the findings register marks as new in the advisory set in force.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OverviewNewAdvisories {
    #[schema(example = 3)]
    pub count: u64,
    #[schema(example = 42)]
    pub advisory_set: i64,
}

/// How the platform is working today: the health strip, and what changed to an install
/// administrator.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OverviewView {
    pub health: OverviewHealth,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since_yesterday: Option<OverviewChanges>,
}

pub(crate) struct OverviewApi<O, S, A> {
    state: O,
    sessions: S,
    administration: A,
}

/// How the platform is working today, for the caller.
#[utoipa::path(
    get,
    path = OVERVIEW,
    operation_id = "read_overview",
    tag = "operations",
    responses(
        (status = 200, description = "How the platform is working today", body = OverviewView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "The overview cannot be read for now", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub(crate) async fn read<O: OverviewState, S: Sessions, A: InstallAdministration>(
    State(api): State<Arc<OverviewApi<O, S, A>>>,
    headers: HeaderMap,
) -> Response {
    let caller = match caller(&api.sessions, &headers).await {
        Ok(Some(caller)) => caller,
        Ok(None) => {
            return problem(
                StatusCode::UNAUTHORIZED,
                "urn:vauban:problem:session-required",
                "Sign in to see how the platform is working.",
            );
        }
        Err(()) => return unavailable(),
    };
    let health = match api.state.health().await {
        Ok(health) => health,
        Err(error) => return stopped(&error).unwrap_or_else(unavailable),
    };
    let since_yesterday = match api.administration.is_administering(&caller).await {
        Ok(false) => None,
        Ok(true) => match api.state.changes_within(CHANGES_WINDOW).await {
            Ok(changes) => Some(OverviewChanges::from(changes)),
            Err(error) => return stopped(&error).unwrap_or_else(unavailable),
        },
        Err(_) => return unavailable(),
    };
    Json(OverviewView {
        health: OverviewHealth::from(health),
        since_yesterday,
    })
    .into_response()
}

impl From<PlatformHealth> for OverviewHealth {
    fn from(health: PlatformHealth) -> Self {
        let feed = OverviewSignal::against(health.feed_age, health.feed_age_threshold);
        let outbox = OverviewSignal::against(Some(health.outbox_age), OUTBOX_AGE_THRESHOLD);
        let parked_deliveries =
            OverviewCount::against(health.parked_deliveries, PARKED_DELIVERIES_THRESHOLD);
        let unevaluated_pulls =
            OverviewCount::against(health.unevaluated_pulls, UNEVALUATED_PULLS_THRESHOLD);
        let unavailable_pulls =
            OverviewCount::against(health.unavailable_pulls, UNAVAILABLE_PULLS_THRESHOLD);
        let degraded = [
            feed.is_breaching.then(|| OverviewDegradation {
                layer: DegradedLayer::AdvisoryFeeds,
                for_seconds: past(health.feed_age, health.feed_age_threshold),
            }),
            (outbox.is_breaching || parked_deliveries.is_breaching).then(|| OverviewDegradation {
                layer: DegradedLayer::EventDelivery,
                for_seconds: past(
                    outbox.is_breaching.then_some(health.outbox_age),
                    OUTBOX_AGE_THRESHOLD,
                ),
            }),
            (unevaluated_pulls.is_breaching || unavailable_pulls.is_breaching).then(|| {
                OverviewDegradation {
                    layer: DegradedLayer::PullEnforcement,
                    for_seconds: health
                        .first_unevaluated_pull_age
                        .max(health.first_unavailable_pull_age)
                        .map(|age| age.as_secs()),
                }
            }),
        ]
        .into_iter()
        .flatten()
        .collect();
        Self {
            feed,
            outbox,
            parked_deliveries,
            unevaluated_pulls,
            unavailable_pulls,
            degraded,
        }
    }
}

/// How long `age` has been past `threshold`, in seconds; none without an age.
fn past(age: Option<Duration>, threshold: Duration) -> Option<u64> {
    age.map(|age| age.saturating_sub(threshold).as_secs())
}

impl OverviewSignal {
    /// An age against its threshold: breaching past it, and where there is no age to measure.
    pub(crate) fn against(age: Option<Duration>, threshold: Duration) -> Self {
        Self {
            age_seconds: age.map(|age| age.as_secs()),
            threshold_seconds: threshold.as_secs(),
            is_breaching: age.is_none_or(|age| age > threshold),
        }
    }
}

impl OverviewCount {
    /// A count against its threshold: breaching past it.
    fn against(count: u64, threshold: u64) -> Self {
        Self {
            count,
            threshold,
            is_breaching: count > threshold,
        }
    }
}

impl From<PlatformChanges> for OverviewChanges {
    fn from(changes: PlatformChanges) -> Self {
        Self {
            ingested: changes.ingested,
            composition_undetermined: changes.composition_undetermined,
            waivers_expiring: changes.waivers_expiring,
            became_non_compliant: changes.became_non_compliant,
            became_non_compliant_under: changes.became_non_compliant_under,
            promotions_refused: changes.promotions_refused,
            new_advisories: changes
                .advisory_set_age
                .filter(|age| *age <= CHANGES_WINDOW)
                .map(|_| OverviewNewAdvisories {
                    count: changes.new_advisories,
                    advisory_set: changes.advisory_set,
                }),
        }
    }
}

fn unavailable() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:vauban:problem:overview-unavailable",
        "How the platform is working cannot be read for now.",
    )
}

/// The route the overview is read by, answering what the composition root was given.
pub fn overview_router<O, S, A>(state: O, sessions: S, administration: A) -> Router
where
    O: OverviewState + 'static,
    S: Sessions + 'static,
    A: InstallAdministration + 'static,
{
    Router::new()
        .route(OVERVIEW, get(read::<O, S, A>))
        .with_state(Arc::new(OverviewApi {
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

    /// The health read, and the age of the advisory set in force.
    struct Install(Option<PlatformHealth>, Duration);

    impl OverviewState for Install {
        async fn health(&self) -> Result<PlatformHealth, OverviewStateUnavailable> {
            self.0
                .ok_or_else(|| OverviewStateUnavailable("the database is down".into()))
        }

        async fn changes_within(
            &self,
            window: Duration,
        ) -> Result<PlatformChanges, OverviewStateUnavailable> {
            assert_eq!(window, CHANGES_WINDOW);
            Ok(PlatformChanges {
                ingested: 847,
                composition_undetermined: 31,
                waivers_expiring: 2,
                became_non_compliant: 4,
                became_non_compliant_under: Some(42),
                promotions_refused: 3,
                advisory_set: 42,
                advisory_set_age: Some(self.1),
                new_advisories: 5,
            })
        }
    }

    const HOUR: Duration = Duration::from_secs(3600);

    const HEALTHY: PlatformHealth = PlatformHealth {
        feed_age: Some(Duration::from_secs(840)),
        feed_age_threshold: Duration::from_secs(24 * 60 * 60),
        outbox_age: Duration::from_secs(3),
        parked_deliveries: 0,
        unevaluated_pulls: 0,
        first_unevaluated_pull_age: None,
        unavailable_pulls: 0,
        first_unavailable_pull_age: None,
    };

    async fn get(
        state: Install,
        is_administering: bool,
        cookie: Option<&str>,
    ) -> (StatusCode, Value) {
        let app = overview_router(state, Session, Administering(is_administering));
        let mut request = Request::get(OVERVIEW);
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
    async fn shows_an_install_administrator_the_health_strip_and_what_changed_since_yesterday() {
        let (status, body) = get(Install(Some(HEALTHY), HOUR), true, Some(SESSION)).await;

        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body,
            json!({
                "health": {
                    "feed": { "ageSeconds": 840, "thresholdSeconds": 86400, "isBreaching": false },
                    "outbox": { "ageSeconds": 3, "thresholdSeconds": 900, "isBreaching": false },
                    "parkedDeliveries": { "count": 0, "threshold": 0, "isBreaching": false },
                    "unevaluatedPulls": { "count": 0, "threshold": 0, "isBreaching": false },
                    "unavailablePulls": { "count": 0, "threshold": 0, "isBreaching": false },
                    "degraded": [],
                },
                "sinceYesterday": {
                    "ingested": 847,
                    "compositionUndetermined": 31,
                    "waiversExpiring": 2,
                    "becameNonCompliant": 4,
                    "becameNonCompliantUnder": 42,
                    "promotionsRefused": 3,
                    "newAdvisories": { "count": 5, "advisorySet": 42 },
                },
            })
        );
    }

    #[tokio::test]
    async fn leaves_out_what_is_new_in_an_advisory_set_committed_before_yesterday() {
        let old = CHANGES_WINDOW + Duration::from_secs(1);

        let (_, body) = get(Install(Some(HEALTHY), old), true, Some(SESSION)).await;

        assert_eq!(body["sinceYesterday"].get("newAdvisories"), None, "{body}");
    }

    #[tokio::test]
    async fn shows_anyone_else_only_the_health_strip() {
        let (status, body) = get(Install(Some(HEALTHY), HOUR), false, Some(SESSION)).await;

        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body.get("sinceYesterday"), None);
        assert_eq!(body["health"]["feed"]["ageSeconds"], 840);
    }

    #[tokio::test]
    async fn marks_a_feed_older_than_its_threshold_as_breaching() {
        let stale = PlatformHealth {
            feed_age: Some(HEALTHY.feed_age_threshold + Duration::from_secs(1)),
            ..HEALTHY
        };

        let (_, body) = get(Install(Some(stale), HOUR), false, Some(SESSION)).await;

        assert_eq!(body["health"]["feed"]["isBreaching"], true);
    }

    #[tokio::test]
    async fn marks_a_feed_exactly_at_its_threshold_as_not_breaching() {
        let at_threshold = PlatformHealth {
            feed_age: Some(HEALTHY.feed_age_threshold),
            ..HEALTHY
        };

        let (_, body) = get(Install(Some(at_threshold), HOUR), false, Some(SESSION)).await;

        assert_eq!(body["health"]["feed"]["isBreaching"], false);
    }

    #[tokio::test]
    async fn judges_a_feed_s_age_by_the_threshold_the_install_sets() {
        let carried_weekly = PlatformHealth {
            feed_age: Some(HOUR * 24 * 6),
            feed_age_threshold: HOUR * 24 * 7,
            ..HEALTHY
        };

        let (_, body) = get(Install(Some(carried_weekly), HOUR), false, Some(SESSION)).await;

        assert_eq!(
            body["health"]["feed"],
            json!({ "ageSeconds": 518_400, "thresholdSeconds": 604_800, "isBreaching": false })
        );
    }

    #[tokio::test]
    async fn marks_a_feed_that_never_synced_as_breaching() {
        let never_synced = PlatformHealth {
            feed_age: None,
            ..HEALTHY
        };

        let (_, body) = get(Install(Some(never_synced), HOUR), false, Some(SESSION)).await;

        assert_eq!(
            body["health"]["feed"],
            json!({ "ageSeconds": null, "thresholdSeconds": 86400, "isBreaching": true })
        );
    }

    #[tokio::test]
    async fn marks_an_outbox_older_than_its_threshold_as_breaching() {
        let lagging = PlatformHealth {
            outbox_age: OUTBOX_AGE_THRESHOLD + Duration::from_secs(1),
            ..HEALTHY
        };

        let (_, body) = get(Install(Some(lagging), HOUR), false, Some(SESSION)).await;

        assert_eq!(body["health"]["outbox"]["isBreaching"], true);
    }

    #[tokio::test]
    async fn degrades_event_delivery_for_any_delivery_given_up_on_however_recent_the_outbox() {
        let parked = PlatformHealth {
            parked_deliveries: 2,
            ..HEALTHY
        };

        let (_, body) = get(Install(Some(parked), HOUR), false, Some(SESSION)).await;

        assert_eq!(
            (
                &body["health"]["parkedDeliveries"],
                &body["health"]["degraded"]
            ),
            (
                &json!({ "count": 2, "threshold": 0, "isBreaching": true }),
                &json!([{ "layer": "eventDelivery", "forSeconds": null }])
            )
        );
    }

    #[tokio::test]
    async fn marks_any_pull_served_without_a_verdict_since_yesterday_as_breaching() {
        let unevaluated = PlatformHealth {
            unevaluated_pulls: 1,
            ..HEALTHY
        };

        let (_, body) = get(Install(Some(unevaluated), HOUR), false, Some(SESSION)).await;

        assert_eq!(
            body["health"]["unevaluatedPulls"],
            json!({ "count": 1, "threshold": 0, "isBreaching": true })
        );
    }

    #[tokio::test]
    async fn degrades_pull_enforcement_from_the_first_pull_refused_because_policy_was_not_asked() {
        let unavailable = PlatformHealth {
            unevaluated_pulls: 1,
            first_unevaluated_pull_age: Some(Duration::from_secs(60)),
            unavailable_pulls: 1,
            first_unavailable_pull_age: Some(Duration::from_secs(7200)),
            ..HEALTHY
        };

        let (_, body) = get(Install(Some(unavailable), HOUR), false, Some(SESSION)).await;

        assert_eq!(
            (
                &body["health"]["unavailablePulls"],
                &body["health"]["degraded"]
            ),
            (
                &json!({ "count": 1, "threshold": 0, "isBreaching": true }),
                &json!([{ "layer": "pullEnforcement", "forSeconds": 7200 }])
            )
        );
    }

    #[tokio::test]
    async fn refuses_a_request_without_a_session() {
        let (status, body) = get(Install(Some(HEALTHY), HOUR), true, None).await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["type"], "urn:vauban:problem:session-required");
    }

    #[tokio::test]
    async fn says_the_overview_is_unavailable_when_the_health_cannot_be_read() {
        let (status, body) = get(Install(None, HOUR), true, Some(SESSION)).await;

        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["type"], "urn:vauban:problem:overview-unavailable");
    }

    #[tokio::test]
    async fn names_each_breaching_signal_s_layer_as_degraded_and_for_how_long() {
        let breaching = PlatformHealth {
            feed_age: Some(HEALTHY.feed_age_threshold + Duration::from_secs(60)),
            outbox_age: OUTBOX_AGE_THRESHOLD + Duration::from_secs(30),
            parked_deliveries: 0,
            unevaluated_pulls: 2,
            first_unevaluated_pull_age: Some(Duration::from_secs(3600)),
            ..HEALTHY
        };

        let (_, body) = get(Install(Some(breaching), HOUR), false, Some(SESSION)).await;

        assert_eq!(
            body["health"]["degraded"],
            json!([
                { "layer": "advisoryFeeds", "forSeconds": 60 },
                { "layer": "eventDelivery", "forSeconds": 30 },
                { "layer": "pullEnforcement", "forSeconds": 3600 },
            ])
        );
    }

    #[tokio::test]
    async fn says_a_feed_that_never_synced_is_degraded_without_saying_for_how_long() {
        let never_synced = PlatformHealth {
            feed_age: None,
            ..HEALTHY
        };

        let (_, body) = get(Install(Some(never_synced), HOUR), false, Some(SESSION)).await;

        assert_eq!(
            body["health"]["degraded"],
            json!([{ "layer": "advisoryFeeds", "forSeconds": null }])
        );
    }
}
