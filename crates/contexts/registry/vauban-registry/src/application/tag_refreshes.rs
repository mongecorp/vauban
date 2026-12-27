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
    /// The upstream no longer has the tag: the tag stays where it is.
    Gone,
    /// The upstream did not answer, or did not give the image it moved the tag to.
    Failed,
    Limited,
}

const OUTCOMES: [(TagRefreshOutcome, &str); 5] = [
    (TagRefreshOutcome::Unchanged, "unchanged"),
    (TagRefreshOutcome::Moved, "moved"),
    (TagRefreshOutcome::Gone, "gone"),
    (TagRefreshOutcome::Failed, "failed"),
    (TagRefreshOutcome::Limited, "limited"),
];

/// The refreshes of remote tags `serve` asked of their upstream, by how each ended.
#[derive(Debug, Default)]
pub struct TagRefreshes([AtomicU64; 5]);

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
                help: "Refreshes of remote tags asked of their upstream, by outcome: failed is an upstream that did not answer or did not give the image it moved the tag to; gone, a tag the upstream no longer has.",
                kind: Kind::Counter,
                value: counted.load(Ordering::Relaxed) as f64,
                labels: vec![(Label::Outcome, *outcome)],
            })
            .collect()
    }
}
