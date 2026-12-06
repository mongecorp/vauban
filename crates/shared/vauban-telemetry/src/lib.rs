//! Signals Vauban exports: metrics in the Prometheus text format, and its events.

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

/// Tells the process's `tracing` events on stdout, at the level `RUST_LOG` names, `info` unless set.
pub fn install() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::fmt::layer())
        .init();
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
