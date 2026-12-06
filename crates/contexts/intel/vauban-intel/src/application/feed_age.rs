use time::OffsetDateTime;
use vauban_telemetry::{Kind, Sample};

use super::port::{AdvisorySets, AdvisorySetsError};

/// How stale the stalest feed is: a correctness signal, alerted (SAD §8.7). None before any sync.
pub async fn feed_age(
    sets: &impl AdvisorySets,
    now: OffsetDateTime,
) -> Result<Option<Sample>, AdvisorySetsError> {
    let refreshed = sets.least_recent_refresh().await?;
    Ok(refreshed.map(|refreshed| Sample {
        name: "vauban_feed_age_seconds",
        help: "Seconds since the least recently refreshed advisory feed last synced.",
        kind: Kind::Gauge,
        value: (now - refreshed).as_seconds_f64(),
        labels: Vec::new(),
    }))
}
