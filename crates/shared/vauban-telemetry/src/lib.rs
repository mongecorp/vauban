//! Signals Vauban exports: for now, metrics in the Prometheus text format.

/// One metric at the moment it is scraped.
#[derive(Debug, Clone, PartialEq)]
pub struct Sample {
    pub name: &'static str,
    pub help: &'static str,
    pub kind: Kind,
    pub value: f64,
    pub labels: Vec<(Label, &'static str)>,
}

/// What a sample may be labelled by. A label's value is fixed at build time, so nothing a request
/// carries, such as a principal or a credential, can reach one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Label {
    Subscriber,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Counter,
    Gauge,
}

impl Label {
    fn key(self) -> &'static str {
        match self {
            Self::Subscriber => "subscriber",
        }
    }
}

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
    format!("{}{labels} {}\n", sample.name, sample.value)
}

/// A label value with its backslashes, quotes and line breaks escaped.
fn escaped(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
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
