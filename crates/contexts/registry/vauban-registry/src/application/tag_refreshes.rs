//! How the refreshes of remote tags ended, counted for Prometheus.

use std::sync::atomic::{AtomicU64, Ordering};

use vauban_telemetry::{Kind, Label, Sample};

/// How one refresh of a remote's tag ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagRefreshOutcome {
    /// The upstream names what the remote holds, or another answer was kept meanwhile.
    Unchanged,
    /// The tag followed its upstream.
    Moved,
    /// The upstream moved the tag, and the image it names now is still downloading, could not be
    /// fetched, or waits for its verdict: the tag stays until a later refresh.
    Waiting,
    /// The upstream no longer has the tag: the tag stays where it is.
    Gone,
    Failed,
    Limited,
}

const OUTCOMES: [(TagRefreshOutcome, &str); 6] = [
    (TagRefreshOutcome::Unchanged, "unchanged"),
    (TagRefreshOutcome::Moved, "moved"),
    (TagRefreshOutcome::Waiting, "waiting"),
    (TagRefreshOutcome::Gone, "gone"),
    (TagRefreshOutcome::Failed, "failed"),
    (TagRefreshOutcome::Limited, "limited"),
];

/// The refreshes of remote tags a worker asked of their upstream, by how each ended.
#[derive(Debug, Default)]
pub struct TagRefreshes([AtomicU64; 6]);

impl TagRefreshes {
    pub fn count(&self, outcome: TagRefreshOutcome) {
        let position = OUTCOMES.iter().position(|(counted, _)| *counted == outcome);
        let position = position.expect("every outcome is among the outcomes counted");
        self.0[position].fetch_add(1, Ordering::Relaxed);
    }

    pub fn samples(&self) -> Vec<Sample> {
        OUTCOMES
            .iter()
            .zip(&self.0)
            .map(|((_, outcome), counted)| Sample {
                name: "vauban_upstream_tag_refreshes_total",
                help: "Refreshes of remote tags asked of their upstream, by outcome: waiting is a tag the upstream moved whose new image is still downloading, could not be fetched or waits for its verdict; gone, a tag the upstream no longer has.",
                kind: Kind::Counter,
                value: counted.load(Ordering::Relaxed) as f64,
                labels: vec![(Label::Outcome, *outcome)],
            })
            .collect()
    }
}
