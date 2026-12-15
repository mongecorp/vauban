//! What waits in the outbox for each subscriber: the signal `work` scales on and the age that is
//! alerted.

use std::time::Duration;

use sqlx::PgExecutor;
use vauban_telemetry::{Kind, Label, Sample};

use crate::OutboxError;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Backlog {
    pub subscriber: &'static str,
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
            labels: vec![(Label::Subscriber, self.subscriber)],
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

/// What waits for `subscriber` among the due events of its `topics`: those it has no delivery of
/// yet, parked apart, whether its own delivery or a previous release parked them.
pub async fn backlog(
    executor: impl PgExecutor<'_>,
    subscriber: &'static str,
    topics: &[String],
) -> Result<Backlog, OutboxError> {
    let read = sqlx::query!(
        r#"WITH waiting AS (
             SELECT greatest(o.enqueued_at, o.available_at) AS due_at, o.parked_at
             FROM outbox o
             WHERE o.topic = ANY($2) AND o.available_at <= now()
               AND NOT EXISTS (
                 SELECT 1 FROM outbox_delivery d WHERE d.event_id = o.id AND d.subscriber = $1
               )
             UNION ALL
             SELECT greatest(o.enqueued_at, o.available_at), coalesce(d.parked_at, o.parked_at)
             FROM outbox o
             JOIN outbox_delivery d ON d.event_id = o.id AND d.subscriber = $1
             WHERE o.topic = ANY($2) AND o.available_at <= now() AND d.delivered_at IS NULL
           )
           SELECT
             count(*) FILTER (WHERE parked_at IS NULL) AS "depth!",
             coalesce(extract(epoch FROM now() - min(due_at) FILTER (WHERE parked_at IS NULL)), 0)::float8 AS "oldest_age_seconds!",
             count(*) FILTER (WHERE parked_at IS NOT NULL) AS "parked!"
           FROM waiting"#,
        subscriber,
        topics,
    )
    .fetch_one(executor)
    .await?;
    Ok(Backlog {
        subscriber,
        depth: read.depth,
        oldest_age: Duration::from_secs_f64(read.oldest_age_seconds),
        parked: read.parked,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BACKLOG: Backlog = Backlog {
        subscriber: "composition",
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
    fn labels_each_gauge_with_its_subscriber() {
        assert!(
            BACKLOG
                .samples()
                .iter()
                .all(|sample| sample.labels == [(Label::Subscriber, "composition")])
        );
    }

    #[test]
    fn exports_the_parked_count_as_a_gauge() {
        assert_eq!(value_of("vauban_outbox_parked"), Some((Kind::Gauge, 1.0)));
    }
}
