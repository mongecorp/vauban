//! What `serve` answered, by protocol, how much of it was a failure of its own, and how long it took.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::repository_answers::{CountedRepository, Outcome, RepositoryAnswers};
use axum::Router;
use axum::extract::Request;
use axum::http::{Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::Response;
use vauban_telemetry::{HistogramPart, Kind, Label, RefusedOnPurpose, Sample};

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

pub(crate) const READ: &str = "read";
pub(crate) const WRITE: &str = "write";

/// The bounds an answer's time is counted under, in milliseconds, and in seconds as Prometheus reads them.
const BOUNDS: [(u64, &str); 12] = [
    (5, "0.005"),
    (10, "0.01"),
    (25, "0.025"),
    (50, "0.05"),
    (100, "0.1"),
    (250, "0.25"),
    (500, "0.5"),
    (1_000, "1"),
    (2_500, "2.5"),
    (5_000, "5"),
    (10_000, "10"),
    (30_000, "30"),
];

/// How long answers took to start: a download's or an upload's own transfer is the client's.
#[derive(Default)]
struct Durations {
    /// The answers within each bound and past the one before it, those past every bound last.
    counted: [AtomicU64; BOUNDS.len() + 1],
    total_microseconds: AtomicU64,
}

impl Durations {
    fn count(&self, took: Duration) {
        let within = |(bound, _): &(u64, &str)| took <= Duration::from_millis(*bound);
        let bucket = BOUNDS.iter().position(within).unwrap_or(BOUNDS.len());
        self.counted[bucket].fetch_add(1, Ordering::Relaxed);
        let microseconds = u64::try_from(took.as_micros()).unwrap_or(u64::MAX);
        self.total_microseconds
            .fetch_add(microseconds, Ordering::Relaxed);
    }

    /// The answers that took no longer than each bound.
    fn up_to(&self) -> impl Iterator<Item = (&'static str, u64)> {
        let bounds = BOUNDS.iter().map(|(_, bound)| *bound).chain(["+Inf"]);
        bounds
            .zip(&self.counted)
            .scan(0, |so_far, (bound, counted)| {
                *so_far += counted.load(Ordering::Relaxed);
                Some((bound, *so_far))
            })
    }

    fn samples(&self, protocol: &'static str, operation: &'static str) -> Vec<Sample> {
        let labels = vec![(Label::Protocol, protocol), (Label::Operation, operation)];
        let part = |part, value, labels| Sample {
            name: "vauban_request_duration_seconds",
            help: "Time from a request's head to its answer's, whatever the answer; what a client then downloads is left out.",
            kind: Kind::Histogram(part),
            value,
            labels,
        };
        let buckets: Vec<(&'static str, u64)> = self.up_to().collect();
        let answered = buckets.last().map_or(0, |(_, answered)| *answered);
        let seconds = self.total_microseconds.load(Ordering::Relaxed) as f64 / 1e6;
        buckets
            .into_iter()
            .map(|(bound, counted)| {
                let labels = [labels.clone(), vec![(Label::UpTo, bound)]].concat();
                part(HistogramPart::Bucket, counted as f64, labels)
            })
            .chain([
                part(HistogramPart::Sum, seconds, labels.clone()),
                part(HistogramPart::Count, answered as f64, labels.clone()),
            ])
            .collect()
    }
}

/// How many requests of one protocol were answered, how many failed under each status, and how long
/// those that read and those that wrote took.
struct Protocol {
    name: &'static str,
    answered: AtomicU64,
    failed: Vec<(&'static str, AtomicU64)>,
    timed: [(&'static str, Durations); 2],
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
            timed: [READ, WRITE].map(|operation| (operation, Durations::default())),
        }
    }
}

/// The requests answered since this process started.
pub struct Answers {
    protocols: Vec<Protocol>,
    repositories: RepositoryAnswers,
}

impl Default for Answers {
    fn default() -> Self {
        let names = PROTOCOLS.iter().map(|(_, name)| *name);
        Self {
            protocols: names.chain([API]).map(Protocol::named).collect(),
            repositories: RepositoryAnswers::default(),
        }
    }
}

impl Answers {
    fn count(&self, protocol: &str, operation: &str, response: &Response, took: Duration) {
        let Some(protocol) = self.protocols.iter().find(|known| known.name == protocol) else {
            return;
        };
        let mut timed = protocol.timed.iter();
        if let Some((_, durations)) = timed.find(|(known, _)| *known == operation) {
            durations.count(took);
        }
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

    /// What was answered for `repositories`, for whoever may read them: each is counted from the
    /// first time it is asked about.
    pub fn samples_of(&self, repositories: &[CountedRepository]) -> Vec<Sample> {
        self.repositories.samples_of(repositories)
    }

    /// What was answered in all, naming no repository.
    pub fn samples(&self) -> Vec<Sample> {
        let answered = self.protocols.iter().map(|protocol| Sample {
            name: "vauban_requests_answered_total",
            help: "Requests answered, whatever the answer.",
            kind: Kind::Counter,
            value: protocol.answered.load(Ordering::Relaxed) as f64,
            labels: vec![(Label::Protocol, protocol.name)],
        });
        let failed = self.protocols.iter().flat_map(|protocol| {
            protocol.failed.iter().map(|(status, failed)| Sample {
                name: "vauban_requests_failed_total",
                help: "Requests serve failed to answer, by the status it gave; 502 is an upstream's failure.",
                kind: Kind::Counter,
                value: failed.load(Ordering::Relaxed) as f64,
                labels: vec![(Label::Protocol, protocol.name), (Label::Status, status)],
            })
        });
        let timed = self.protocols.iter().flat_map(|protocol| {
            let timed = protocol.timed.iter();
            timed.flat_map(|(operation, durations)| durations.samples(protocol.name, operation))
        });
        answered.chain(failed).chain(timed).collect()
    }
}

/// Counts and times in `answers` what `router` answers, but to the cluster's probes.
pub fn counting_answers(router: Router, answers: Arc<Answers>) -> Router {
    router.layer(middleware::from_fn(move |request: Request, next: Next| {
        let answers = answers.clone();
        async move {
            let protocol = protocol_of(request.uri().path());
            let operation = operation_of(request.method());
            let is_download = request.method() == Method::GET;
            let repository = protocol.and_then(|protocol| {
                let (_, below) = request
                    .uri()
                    .path()
                    .trim_start_matches('/')
                    .split_once('/')?;
                answers.repositories.counted_at(protocol, below)
            });
            let asked = Instant::now();
            let response = next.run(request).await;
            if let Some(protocol) = protocol {
                answers.count(protocol, operation, &response, asked.elapsed());
            }
            if let Some(repository) = repository {
                let outcome = outcome_of(&response);
                let is_sent = is_download && outcome == Outcome::Served;
                let sent = is_sent.then(|| announced_length(&response)).flatten();
                let sent = sent.unwrap_or_default();
                repository.count(operation, outcome, sent);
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

fn operation_of(method: &Method) -> &'static str {
    if method.is_safe() { READ } else { WRITE }
}

fn outcome_of(response: &Response) -> Outcome {
    let status = response.status();
    if failure_of(response).is_some() {
        Outcome::Failed
    } else if status.is_client_error() || status.is_server_error() {
        Outcome::Refused
    } else {
        Outcome::Served
    }
}

fn announced_length(response: &Response) -> Option<u64> {
    let length = response.headers().get(header::CONTENT_LENGTH)?;
    length.to_str().ok()?.parse().ok()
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
    use axum::routing::{any, get};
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
            .filter(|line| !line.starts_with("vauban_request_duration_seconds"))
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

    /// How many answers each series that is not zero timed, by its protocol and operation.
    async fn timed(requests: &[(Method, &str)]) -> Vec<String> {
        let answers = Arc::new(Answers::default());
        let served = Router::new()
            .route("/v2/{*path}", any(StatusCode::OK))
            .route("/api/{*path}", any(StatusCode::OK))
            .route("/health", any(StatusCode::OK));
        let served = counting_answers(served, answers.clone());
        for (method, path) in requests {
            let request = Request::builder().method(method).uri(*path);
            let request = request.body(Body::empty()).unwrap();
            served.clone().oneshot(request).await.unwrap();
        }
        vauban_telemetry::prometheus_text(&answers.samples())
            .lines()
            .filter_map(|line| line.strip_prefix("vauban_request_duration_seconds_count"))
            .filter(|series| !series.ends_with(" 0"))
            .map(str::to_owned)
            .collect()
    }

    #[tokio::test]
    async fn times_what_reads_apart_from_what_writes() {
        let asked = [
            (Method::GET, "/v2/team/app/manifests/v1"),
            (Method::HEAD, "/v2/team/app/manifests/v1"),
            (Method::PUT, "/v2/team/app/manifests/v1"),
            (Method::DELETE, "/api/tokens/1"),
        ];
        assert_eq!(
            timed(&asked).await,
            [
                r#"{protocol="oci",operation="read"} 2"#,
                r#"{protocol="oci",operation="write"} 1"#,
                r#"{protocol="api",operation="write"} 1"#,
            ]
        );
    }

    #[tokio::test]
    async fn times_no_probe_of_the_cluster() {
        assert!(timed(&[(Method::GET, "/health")]).await.is_empty());
    }

    #[test]
    fn counts_an_answer_in_every_bucket_it_was_quick_enough_for() {
        let durations = Durations::default();
        durations.count(Duration::from_millis(300));
        durations.count(Duration::from_secs(60));

        let buckets: Vec<(&str, u64)> = durations.up_to().collect();

        assert_eq!(
            buckets[4..],
            [
                ("0.1", 0),
                ("0.25", 0),
                ("0.5", 1),
                ("1", 1),
                ("2.5", 1),
                ("5", 1),
                ("10", 1),
                ("30", 1),
                ("+Inf", 2),
            ]
        );
    }

    async fn seven_bytes() -> impl IntoResponse {
        ([(header::CONTENT_LENGTH, "7")], "a layer")
    }

    /// What is counted of `team` and `team/app`, scraped before each of `requests` was asked.
    async fn counted_apart(requests: &[(Method, &str)]) -> Vec<String> {
        let named = ["team", "team/app"].map(|name| CountedRepository {
            protocol: "oci",
            name: name.to_owned(),
        });
        let answers = Arc::new(Answers::default());
        answers.samples_of(&named);
        let served = Router::new()
            .route("/v2/team/unknown", any(StatusCode::NOT_FOUND))
            .route("/v2/team/broken", any(StatusCode::INTERNAL_SERVER_ERROR))
            .route("/v2/{*path}", any(seven_bytes))
            .route("/npm/{*path}", any(seven_bytes));
        let served = counting_answers(served, answers.clone());
        for (method, path) in requests {
            let request = Request::builder().method(method).uri(*path);
            let request = request.body(Body::empty()).unwrap();
            served.clone().oneshot(request).await.unwrap();
        }
        vauban_telemetry::prometheus_text(&answers.samples_of(&named))
            .lines()
            .filter_map(|line| line.strip_prefix("vauban_repository_"))
            .filter(|series| !series.ends_with(" 0"))
            .map(str::to_owned)
            .collect()
    }

    #[tokio::test]
    async fn counts_a_repository_apart_with_what_is_reached_below_it() {
        let asked = [
            (Method::GET, "/v2/team/app/blobs/1"),
            (Method::PUT, "/v2/team/app/manifests/1"),
            (Method::GET, "/v2/team/library/alpine/manifests/1"),
        ];
        assert_eq!(
            counted_apart(&asked).await,
            [
                r#"requests_total{protocol="oci",repository="team",operation="read",outcome="served"} 1"#,
                r#"requests_total{protocol="oci",repository="team/app",operation="read",outcome="served"} 1"#,
                r#"requests_total{protocol="oci",repository="team/app",operation="write",outcome="served"} 1"#,
                r#"sent_bytes_total{protocol="oci",repository="team"} 7"#,
                r#"sent_bytes_total{protocol="oci",repository="team/app"} 7"#,
            ]
        );
    }

    #[tokio::test]
    async fn counts_apart_what_was_refused_a_repository_s_client_from_what_failed() {
        let asked = [
            (Method::GET, "/v2/team/unknown"),
            (Method::GET, "/v2/team/broken"),
        ];
        assert_eq!(
            counted_apart(&asked).await,
            [
                r#"requests_total{protocol="oci",repository="team",operation="read",outcome="refused"} 1"#,
                r#"requests_total{protocol="oci",repository="team",operation="read",outcome="failed"} 1"#,
            ]
        );
    }

    #[tokio::test]
    async fn counts_no_repository_a_scrape_has_not_named_nor_one_of_another_protocol() {
        let asked = [
            (Method::GET, "/v2/teammate/app/manifests/1"),
            (Method::GET, "/npm/team/left-pad"),
        ];
        assert!(counted_apart(&asked).await.is_empty());
    }
}
