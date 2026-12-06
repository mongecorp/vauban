//! What waits in the outbox: the signal `work` scales on and the age that is alerted.

use std::time::Duration;

use sqlx::PgExecutor;
use vauban_telemetry::{Kind, Sample};

use crate::OutboxError;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Backlog {
    pub depth: i64,
    pub oldest_age: Duration,
    pub parked: i64,
}

impl Backlog {
    pub fn samples(&self) -> Vec<Sample> {
        let gauge = |name, help, value| Sample {
            name,
            help,
            kind: Kind::Gauge,
            value,
            labels: Vec::new(),
        };
        vec![
            gauge(
                "vauban_outbox_depth",
                "Events waiting for delivery.",
                self.depth as f64,
            ),
            gauge(
                "vauban_outbox_oldest_age_seconds",
                "How long the event waiting longest has waited.",
                self.oldest_age.as_secs_f64(),
            ),
            gauge(
                "vauban_outbox_parked",
                "Events parked after failing every attempt.",
                self.parked as f64,
            ),
        ]
    }
}

pub async fn backlog(executor: impl PgExecutor<'_>) -> Result<Backlog, OutboxError> {
    let read = sqlx::query!(
        r#"SELECT
             count(*) FILTER (WHERE parked_at IS NULL) AS "depth!",
             coalesce(extract(epoch FROM now() - min(enqueued_at) FILTER (WHERE parked_at IS NULL)), 0)::float8 AS "oldest_age_seconds!",
             count(*) FILTER (WHERE parked_at IS NOT NULL) AS "parked!"
           FROM outbox"#
    )
    .fetch_one(executor)
    .await?;
    Ok(Backlog {
        depth: read.depth,
        oldest_age: Duration::from_secs_f64(read.oldest_age_seconds),
        parked: read.parked,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BACKLOG: Backlog = Backlog {
        depth: 4,
        oldest_age: Duration::from_millis(1500),
        parked: 1,
    };

    fn value_of(name: &str) -> Option<(Kind, f64)> {
        BACKLOG
            .samples()
            .into_iter()
            .find(|sample| sample.name == name)
            .map(|sample| (sample.kind, sample.value))
    }

    #[test]
    fn exports_the_depth_as_a_gauge() {
        assert_eq!(value_of("vauban_outbox_depth"), Some((Kind::Gauge, 4.0)));
    }

    #[test]
    fn exports_the_oldest_age_in_seconds_as_a_gauge() {
        assert_eq!(
            value_of("vauban_outbox_oldest_age_seconds"),
            Some((Kind::Gauge, 1.5))
        );
    }

    #[test]
    fn exports_the_parked_count_as_a_gauge() {
        assert_eq!(value_of("vauban_outbox_parked"), Some((Kind::Gauge, 1.0)));
    }
}
