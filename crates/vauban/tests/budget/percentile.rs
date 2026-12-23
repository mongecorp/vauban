//! The 95th percentile a budget holds a measure to.

use std::time::Duration;

/// The fewest samples whose 95th percentile leaves one above it.
pub const SAMPLES: usize = 20;

/// The nearest-rank 95th percentile of `took`: the fastest that 95% of the samples do not exceed.
pub fn p95(mut took: Vec<Duration>) -> Duration {
    assert!(
        took.len() >= SAMPLES,
        "a 95th percentile of {} samples is their slowest",
        took.len()
    );
    took.sort();
    took[(took.len() * 95).div_ceil(100) - 1]
}

fn milliseconds(each: impl IntoIterator<Item = u64>) -> Vec<Duration> {
    each.into_iter().map(Duration::from_millis).collect()
}

#[test]
fn the_95th_percentile_of_twenty_leaves_the_slowest_above_it() {
    assert_eq!(p95(milliseconds(1..=20)), Duration::from_millis(19));
}

#[test]
fn the_95th_percentile_of_forty_leaves_the_two_slowest_above_it() {
    assert_eq!(p95(milliseconds(1..=40)), Duration::from_millis(38));
}

#[test]
fn the_95th_percentile_reads_the_samples_in_any_order() {
    assert_eq!(p95(milliseconds((1..=20).rev())), Duration::from_millis(19));
}

#[test]
#[should_panic(expected = "a 95th percentile of 5 samples is their slowest")]
fn refuses_a_95th_percentile_of_too_few_samples() {
    p95(milliseconds(1..=5));
}
