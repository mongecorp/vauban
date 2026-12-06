//! Signals Vauban exports: metrics in the Prometheus text format, and its events.

use opentelemetry::trace::TracerProvider;
use opentelemetry_http::{Bytes, HttpClient, HttpError, Request, Response};
use opentelemetry_otlp::{SpanExporter, WithHttpConfig};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::trace::SdkTracerProvider;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// One metric at the moment it is scraped.
#[derive(Debug, Clone, PartialEq)]
pub struct Sample {
    pub name: &'static str,
    pub help: &'static str,
    pub kind: Kind,
    pub value: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Counter,
    Gauge,
}

/// The samples in the Prometheus text exposition format.
pub fn prometheus_text(samples: &[Sample]) -> String {
    samples
        .iter()
        .map(|sample| {
            let kind = match sample.kind {
                Kind::Counter => "counter",
                Kind::Gauge => "gauge",
            };
            format!(
                "# HELP {name} {help}\n# TYPE {name} {kind}\n{name} {value}\n",
                name = sample.name,
                help = sample.help,
                value = sample.value,
            )
        })
        .collect()
}

/// Where spans are exported; unset, none leaves the process.
const OTLP_ENDPOINT: &str = "OTEL_EXPORTER_OTLP_ENDPOINT";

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
        }]);
        assert!(text.contains("# TYPE vauban_read_cache_disabled gauge\n"));
        assert!(text.ends_with("vauban_read_cache_disabled 1\n"));
    }

    #[test]
    fn writes_nothing_for_no_samples() {
        assert_eq!(prometheus_text(&[]), "");
    }

    #[test]
    fn a_sample_carries_no_label_so_no_credential_or_principal_reaches_one() {
        let text = prometheus_text(&[Sample {
            name: "vauban_outbox_depth",
            help: "Undelivered outbox events.",
            kind: Kind::Gauge,
            value: 1.0,
        }]);
        assert!(text.lines().all(|line| !line.contains('{')), "{text}");
    }
}
