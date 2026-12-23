//! What `serve` answered, by protocol, and how much of it was a failure of its own.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::Router;
use axum::extract::Request;
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::Response;
use vauban_telemetry::{Kind, Label, RefusedOnPurpose, Sample};

/// The first segment of a path each protocol answers under, and its name; all else is Vauban's API.
const PROTOCOLS: [(&str, &str); 3] = [("v2", "oci"), ("npm", "npm"), ("maven", "maven")];
const API: &str = "api";
/// Asked by the cluster, not by a client: they answer while everything else fails.
const PROBES: [&str; 2] = ["health", "metrics"];

const FAILURES: [(StatusCode, &str); 3] = [
    (StatusCode::INTERNAL_SERVER_ERROR, "500"),
    (StatusCode::BAD_GATEWAY, "502"),
    (StatusCode::SERVICE_UNAVAILABLE, "503"),
];
const ANOTHER_FAILURE: &str = "other";

/// How many requests of one protocol were answered, and how many failed under each status.
struct Protocol {
    name: &'static str,
    answered: AtomicU64,
    failed: Vec<(&'static str, AtomicU64)>,
}

impl Protocol {
    fn named(name: &'static str) -> Self {
        let statuses = FAILURES.iter().map(|(_, status)| *status);
        Self {
            name,
            answered: AtomicU64::new(0),
            failed: statuses
                .chain([ANOTHER_FAILURE])
                .map(|status| (status, AtomicU64::new(0)))
                .collect(),
        }
    }
}

/// The requests answered since this process started.
pub struct Answers(Vec<Protocol>);

impl Default for Answers {
    fn default() -> Self {
        let names = PROTOCOLS.iter().map(|(_, name)| *name);
        Self(names.chain([API]).map(Protocol::named).collect())
    }
}

impl Answers {
    fn count(&self, protocol: &str, response: &Response) {
        let Some(protocol) = self.0.iter().find(|known| known.name == protocol) else {
            return;
        };
        protocol.answered.fetch_add(1, Ordering::Relaxed);
        let failure = failure_of(response);
        let failed = protocol
            .failed
            .iter()
            .find(|(status, _)| Some(*status) == failure);
        if let Some((_, failed)) = failed {
            failed.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn samples(&self) -> Vec<Sample> {
        let answered = self.0.iter().map(|protocol| Sample {
            name: "vauban_requests_answered_total",
            help: "Requests answered, whatever the answer.",
            kind: Kind::Counter,
            value: protocol.answered.load(Ordering::Relaxed) as f64,
            labels: vec![(Label::Protocol, protocol.name)],
        });
        let failed = self.0.iter().flat_map(|protocol| {
            protocol.failed.iter().map(|(status, failed)| Sample {
                name: "vauban_requests_failed_total",
                help: "Requests serve failed to answer, by the status it gave; 502 is an upstream's failure.",
                kind: Kind::Counter,
                value: failed.load(Ordering::Relaxed) as f64,
                labels: vec![(Label::Protocol, protocol.name), (Label::Status, status)],
            })
        });
        answered.chain(failed).collect()
    }
}

/// Counts in `answers` what `router` answers, but to the cluster's probes.
pub fn counting_answers(router: Router, answers: Arc<Answers>) -> Router {
    router.layer(middleware::from_fn(move |request: Request, next: Next| {
        let answers = answers.clone();
        async move {
            let protocol = protocol_of(request.uri().path());
            let response = next.run(request).await;
            if let Some(protocol) = protocol {
                answers.count(protocol, &response);
            }
            response
        }
    }))
}

fn protocol_of(path: &str) -> Option<&'static str> {
    let first = path.trim_start_matches('/').split('/').next()?;
    if PROBES.contains(&first) {
        return None;
    }
    let named = PROTOCOLS.iter().find(|(prefix, _)| *prefix == first);
    Some(named.map_or(API, |(_, name)| name))
}

/// The status a failure is counted under; none for an answer meant as it is, such as when to retry.
fn failure_of(response: &Response) -> Option<&'static str> {
    let is_meant = response.headers().contains_key(header::RETRY_AFTER)
        || response.extensions().get::<RefusedOnPurpose>().is_some();
    if is_meant || !response.status().is_server_error() {
        return None;
    }
    let known = FAILURES
        .iter()
        .find(|(status, _)| *status == response.status());
    Some(known.map_or(ANOTHER_FAILURE, |(_, status)| status))
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::response::IntoResponse;
    use axum::routing::get;
    use tower::ServiceExt;

    use super::*;

    async fn being_evaluated() -> Response {
        (
            [(header::RETRY_AFTER, "5")],
            StatusCode::SERVICE_UNAVAILABLE,
        )
            .into_response()
    }

    async fn given_up() -> Response {
        let mut response = StatusCode::SERVICE_UNAVAILABLE.into_response();
        response.extensions_mut().insert(RefusedOnPurpose);
        response
    }

    /// The series that are not zero once each of `paths` was asked, as Prometheus reads them.
    async fn counted(paths: &[&str]) -> Vec<String> {
        let answers = Arc::new(Answers::default());
        let served = Router::new()
            .route("/v2/{*path}", get(StatusCode::INTERNAL_SERVER_ERROR))
            .route("/npm/evaluated", get(being_evaluated))
            .route("/npm/given-up", get(given_up))
            .route("/maven/unreachable", get(StatusCode::BAD_GATEWAY))
            .route("/maven/another", get(StatusCode::INSUFFICIENT_STORAGE))
            .route("/api/unavailable", get(StatusCode::SERVICE_UNAVAILABLE))
            .route("/health", get(StatusCode::OK))
            .route("/metrics", get(StatusCode::OK));
        let served = counting_answers(served, answers.clone());
        for path in paths {
            let request = Request::get(*path).body(Body::empty()).unwrap();
            served.clone().oneshot(request).await.unwrap();
        }
        vauban_telemetry::prometheus_text(&answers.samples())
            .lines()
            .filter(|line| !line.starts_with('#') && !line.ends_with(" 0"))
            .map(|line| line.trim_start_matches("vauban_requests_").to_owned())
            .collect()
    }

    #[tokio::test]
    async fn counts_a_failure_by_its_protocol_and_status_and_never_by_what_was_asked() {
        assert_eq!(
            counted(&["/v2/team/app/manifests/v1", "/api/unavailable"]).await,
            [
                r#"answered_total{protocol="oci"} 1"#,
                r#"answered_total{protocol="api"} 1"#,
                r#"failed_total{protocol="oci",status="500"} 1"#,
                r#"failed_total{protocol="api",status="503"} 1"#,
            ]
        );
    }

    #[tokio::test]
    async fn counts_a_failure_of_an_upstream_apart_and_a_rarer_one_as_another() {
        assert_eq!(
            counted(&["/maven/unreachable", "/maven/another"]).await,
            [
                r#"answered_total{protocol="maven"} 2"#,
                r#"failed_total{protocol="maven",status="502"} 1"#,
                r#"failed_total{protocol="maven",status="other"} 1"#,
            ]
        );
    }

    #[tokio::test]
    async fn counts_no_failure_for_an_answer_that_says_when_to_retry_or_refuses_on_purpose() {
        assert_eq!(
            counted(&["/npm/evaluated", "/npm/given-up"]).await,
            [r#"answered_total{protocol="npm"} 2"#]
        );
    }

    #[tokio::test]
    async fn counts_a_path_nothing_answers_as_no_failure() {
        assert_eq!(
            counted(&["/nowhere"]).await,
            [r#"answered_total{protocol="api"} 1"#]
        );
    }

    #[tokio::test]
    async fn leaves_the_cluster_s_probes_out() {
        assert!(counted(&["/health", "/metrics"]).await.is_empty());
    }
}
