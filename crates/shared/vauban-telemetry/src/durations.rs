//! How long something took, counted as a Prometheus histogram.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::{HistogramPart, Kind, Label, Sample};

/// The bounds a time is counted under, in milliseconds, and in seconds as Prometheus reads them.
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

#[derive(Debug, Default)]
pub struct Durations {
    /// Those within each bound and past the one before it, those past every bound last.
    counted: [AtomicU64; BOUNDS.len() + 1],
    total_microseconds: AtomicU64,
}

impl Durations {
    pub fn count(&self, took: Duration) {
        let within = |(bound, _): &(u64, &str)| took <= Duration::from_millis(*bound);
        let bucket = BOUNDS.iter().position(within).unwrap_or(BOUNDS.len());
        self.counted[bucket].fetch_add(1, Ordering::Relaxed);
        let microseconds = u64::try_from(took.as_micros()).unwrap_or(u64::MAX);
        self.total_microseconds
            .fetch_add(microseconds, Ordering::Relaxed);
    }

    /// Those that took no longer than each bound.
    fn up_to(&self) -> impl Iterator<Item = (&'static str, u64)> {
        let bounds = BOUNDS.iter().map(|(_, bound)| *bound).chain(["+Inf"]);
        bounds
            .zip(&self.counted)
            .scan(0, |so_far, (bound, counted)| {
                *so_far += counted.load(Ordering::Relaxed);
                Some((bound, *so_far))
            })
    }

    pub fn samples(
        &self,
        name: &'static str,
        help: &'static str,
        labels: &[(Label, &'static str)],
    ) -> Vec<Sample> {
        let part = |part, value, labels| Sample {
            name,
            help,
            kind: Kind::Histogram(part),
            value,
            labels,
        };
        let buckets: Vec<(&'static str, u64)> = self.up_to().collect();
        let counted = buckets.last().map_or(0, |(_, counted)| *counted);
        let seconds = self.total_microseconds.load(Ordering::Relaxed) as f64 / 1e6;
        buckets
            .into_iter()
            .map(|(bound, counted)| {
                let labels = [labels, &[(Label::UpTo, bound)]].concat();
                part(HistogramPart::Bucket, counted as f64, labels)
            })
            .chain([
                part(HistogramPart::Sum, seconds, labels.to_vec()),
                part(HistogramPart::Count, counted as f64, labels.to_vec()),
            ])
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_a_time_in_every_bucket_it_was_quick_enough_for() {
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
}
