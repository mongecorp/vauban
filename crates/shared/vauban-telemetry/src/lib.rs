//! Signals Vauban exports: metrics in the Prometheus text format, and its events.

use opentelemetry::trace::TracerProvider;
use opentelemetry_http::{Bytes, HttpClient, HttpError, Request, Response};
use opentelemetry_otlp::{SpanExporter, WithHttpConfig};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::trace::SdkTracerProvider;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

mod durations;

pub use durations::Durations;

/// One metric at the moment it is scraped.
#[derive(Debug, Clone, PartialEq)]
pub struct Sample {
    pub name: &'static str,
    pub help: &'static str,
    pub kind: Kind,
    pub value: f64,
    pub labels: Vec<(Label, &'static str)>,
}

/// What a sample may be labelled by. A label's value is fixed at build time, or by configuration for
/// a repository's name, so nothing a request carries, such as a principal or a credential, can reach
/// one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Label {
    Operation,
    Outcome,
    Protocol,
    Repository,
    Status,
    Subscriber,
    /// The bound of a histogram's bucket.
    UpTo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Counter,
    Gauge,
    Histogram(HistogramPart),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistogramPart {
    /// Labelled by the bound it counts up to, `+Inf` last.
    Bucket,
    Sum,
    Count,
}

impl Kind {
    /// What a series' name adds to its metric's.
    fn suffix(self) -> &'static str {
        match self {
            Self::Counter | Self::Gauge => "",
            Self::Histogram(HistogramPart::Bucket) => "_bucket",
            Self::Histogram(HistogramPart::Sum) => "_sum",
            Self::Histogram(HistogramPart::Count) => "_count",
        }
    }
}

impl Label {
    fn key(self) -> &'static str {
        match self {
            Self::Operation => "operation",
            Self::Outcome => "outcome",
            Self::Protocol => "protocol",
            Self::Repository => "repository",
            Self::Status => "status",
            Self::Subscriber => "subscriber",
            Self::UpTo => "le",
        }
    }
}

/// Carried by an answer whose status reads as a failure though it is meant: it is counted as none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefusedOnPurpose;

/// The samples in the Prometheus text exposition format, each metric's samples together under one
/// HELP and TYPE, in the order the metrics first appear.
pub fn prometheus_text(samples: &[Sample]) -> String {
    let mut names: Vec<&'static str> = Vec::new();
    for sample in samples {
        if !names.contains(&sample.name) {
            names.push(sample.name);
        }
    }
    names
        .into_iter()
        .map(|name| {
            let metric: Vec<&Sample> = samples
                .iter()
                .filter(|sample| sample.name == name)
                .collect();
            family(metric[0]) + &metric.into_iter().map(series).collect::<String>()
        })
        .collect()
}

fn family(sample: &Sample) -> String {
    let kind = match sample.kind {
        Kind::Counter => "counter",
        Kind::Gauge => "gauge",
        Kind::Histogram(_) => "histogram",
    };
    format!(
        "# HELP {name} {help}\n# TYPE {name} {kind}\n",
        name = sample.name,
        help = sample.help,
    )
}

fn series(sample: &Sample) -> String {
    let labels: Vec<String> = sample
        .labels
        .iter()
        .map(|(label, value)| format!("{}=\"{}\"", label.key(), escaped(value)))
        .collect();
    let labels = if labels.is_empty() {
        String::new()
    } else {
        format!("{{{}}}", labels.join(","))
    };
    let suffix = sample.kind.suffix();
    format!("{}{suffix}{labels} {}\n", sample.name, sample.value)
}

/// A label value with its backslashes, quotes and line breaks escaped.
fn escaped(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// Where spans are exported; unset, none leaves the process.
pub const OTLP_ENDPOINT: &str = "OTEL_EXPORTER_OTLP_ENDPOINT";

#[derive(Debug, thiserror::Error)]
pub enum TelemetryError {
    #[error("the OTLP exporter could not be built: {0}")]
    Exporter(String),
}

/// Exports the spans still buffered when dropped.
pub struct TelemetryGuard {
    spans: Option<SdkTracerProvider>,
}

impl Drop for TelemetryGuard {
    fn drop(&mut self) {
        if let Some(spans) = self.spans.take() {
            let _ = spans.shutdown();
        }
    }
}

/// Tells the process's `tracing` events on stdout, at the level `RUST_LOG` names, `info` unless
/// set; and exports its spans as `service` when `OTEL_EXPORTER_OTLP_ENDPOINT` names a collector.
pub fn install(service: &'static str) -> Result<TelemetryGuard, TelemetryError> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let spans = match std::env::var_os(OTLP_ENDPOINT) {
        Some(_) => Some(span_exporter(service)?),
        None => None,
    };
    let exported = spans
        .as_ref()
        .map(|provider| tracing_opentelemetry::layer().with_tracer(provider.tracer(service)));
    tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::fmt::layer())
        .with(exported)
        .init();
    Ok(TelemetryGuard { spans })
}

fn span_exporter(service: &'static str) -> Result<SdkTracerProvider, TelemetryError> {
    let client = OnTheRuntime {
        client: vauban_tls::http_client()
            .build()
            .map_err(|error| TelemetryError::Exporter(error.to_string()))?,
        runtime: tokio::runtime::Handle::try_current()
            .map_err(|error| TelemetryError::Exporter(error.to_string()))?,
    };
    let exporter = SpanExporter::builder()
        .with_http()
        .with_http_client(client)
        .build()
        .map_err(|error| TelemetryError::Exporter(error.to_string()))?;
    let mut resource = Resource::builder();
    if std::env::var_os("OTEL_SERVICE_NAME").is_none() {
        resource = resource.with_service_name(service);
    }
    Ok(SdkTracerProvider::builder()
        .with_batch_exporter(exporter)
        .with_resource(resource.build())
        .build())
}

/// Sends the exporter's requests on the process's Tokio runtime: the batch exporter runs on a
/// thread of its own, where the TLS client cannot.
#[derive(Debug)]
struct OnTheRuntime {
    client: reqwest::Client,
    runtime: tokio::runtime::Handle,
}

#[async_trait::async_trait]
impl HttpClient for OnTheRuntime {
    async fn send_bytes(&self, request: Request<Bytes>) -> Result<Response<Bytes>, HttpError> {
        let client = self.client.clone();
        self.runtime
            .spawn(async move {
                let answered = client.execute(reqwest::Request::try_from(request)?).await?;
                let mut response = Response::builder().status(answered.status());
                if let Some(headers) = response.headers_mut() {
                    *headers = answered.headers().clone();
                }
                Ok(response.body(answered.bytes().await?)?)
            })
            .await?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_a_counter_with_its_help_and_type() {
        let text = prometheus_text(&[Sample {
            name: "vauban_read_cache_hits_total",
            help: "Reads served from the read cache.",
            kind: Kind::Counter,
            value: 3.0,
            labels: Vec::new(),
        }]);
        assert_eq!(
            text,
            "# HELP vauban_read_cache_hits_total Reads served from the read cache.\n\
             # TYPE vauban_read_cache_hits_total counter\n\
             vauban_read_cache_hits_total 3\n"
        );
    }

    #[test]
    fn writes_a_gauge() {
        let text = prometheus_text(&[Sample {
            name: "vauban_read_cache_disabled",
            help: "1 when repeated failures disabled the read cache.",
            kind: Kind::Gauge,
            value: 1.0,
            labels: Vec::new(),
        }]);
        assert!(text.contains("# TYPE vauban_read_cache_disabled gauge\n"));
        assert!(text.ends_with("vauban_read_cache_disabled 1\n"));
    }

    #[test]
    fn writes_a_histogram_under_one_help_and_type_with_its_buckets_its_sum_and_its_count() {
        let part = |part, value, labels| Sample {
            name: "vauban_request_duration_seconds",
            help: "Time to answer.",
            kind: Kind::Histogram(part),
            value,
            labels,
        };
        let text = prometheus_text(&[
            part(HistogramPart::Bucket, 1.0, vec![(Label::UpTo, "0.1")]),
            part(HistogramPart::Bucket, 2.0, vec![(Label::UpTo, "+Inf")]),
            part(HistogramPart::Sum, 0.75, Vec::new()),
            part(HistogramPart::Count, 2.0, Vec::new()),
        ]);
        assert_eq!(
            text,
            "# HELP vauban_request_duration_seconds Time to answer.\n\
             # TYPE vauban_request_duration_seconds histogram\n\
             vauban_request_duration_seconds_bucket{le=\"0.1\"} 1\n\
             vauban_request_duration_seconds_bucket{le=\"+Inf\"} 2\n\
             vauban_request_duration_seconds_sum 0.75\n\
             vauban_request_duration_seconds_count 2\n"
        );
    }

    #[test]
    fn writes_nothing_for_no_samples() {
        assert_eq!(prometheus_text(&[]), "");
    }

    #[test]
    fn a_sample_labels_only_by_subscriber_with_a_name_fixed_at_build_time() {
        const COMPOSITION: &str = "composition";
        let text = prometheus_text(&[Sample {
            name: "vauban_outbox_depth",
            help: "Deliveries waiting.",
            kind: Kind::Gauge,
            value: 1.0,
            labels: vec![(Label::Subscriber, COMPOSITION)],
        }]);
        assert!(
            text.ends_with("vauban_outbox_depth{subscriber=\"composition\"} 1\n"),
            "{text}"
        );
    }

    #[test]
    fn writes_the_help_and_type_of_a_metric_once_even_when_its_samples_interleave_with_others() {
        let gauge = |name, subscriber| Sample {
            name,
            help: "A backlog gauge.",
            kind: Kind::Gauge,
            value: 1.0,
            labels: vec![(Label::Subscriber, subscriber)],
        };
        let text = prometheus_text(&[
            gauge("vauban_outbox_depth", "composition"),
            gauge("vauban_outbox_parked", "composition"),
            gauge("vauban_outbox_depth", "intel"),
        ]);
        assert_eq!(
            text,
            "# HELP vauban_outbox_depth A backlog gauge.\n\
             # TYPE vauban_outbox_depth gauge\n\
             vauban_outbox_depth{subscriber=\"composition\"} 1\n\
             vauban_outbox_depth{subscriber=\"intel\"} 1\n\
             # HELP vauban_outbox_parked A backlog gauge.\n\
             # TYPE vauban_outbox_parked gauge\n\
             vauban_outbox_parked{subscriber=\"composition\"} 1\n"
        );
    }

    #[test]
    fn escapes_a_label_value_as_the_exposition_format_requires() {
        let text = prometheus_text(&[Sample {
            name: "vauban_outbox_depth",
            help: "Deliveries waiting.",
            kind: Kind::Gauge,
            value: 1.0,
            labels: vec![(Label::Subscriber, "a\\b\"c\nd")],
        }]);
        assert!(
            text.ends_with("vauban_outbox_depth{subscriber=\"a\\\\b\\\"c\\nd\"} 1\n"),
            "{text}"
        );
    }

    #[test]
    fn writes_the_help_and_type_of_a_metric_once_for_all_its_labelled_samples() {
        let depth = |subscriber, value| Sample {
            name: "vauban_outbox_depth",
            help: "Deliveries waiting.",
            kind: Kind::Gauge,
            value,
            labels: vec![(Label::Subscriber, subscriber)],
        };
        let text = prometheus_text(&[depth("composition", 1.0), depth("intel", 2.0)]);
        assert_eq!(
            text,
            "# HELP vauban_outbox_depth Deliveries waiting.\n\
             # TYPE vauban_outbox_depth gauge\n\
             vauban_outbox_depth{subscriber=\"composition\"} 1\n\
             vauban_outbox_depth{subscriber=\"intel\"} 2\n"
        );
    }
}
