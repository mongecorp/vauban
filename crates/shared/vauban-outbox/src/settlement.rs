//! How far a subscriber is with the events naming something. An event is deleted only once every
//! subscriber has settled it, so one no longer kept is owed by nobody.

use std::collections::HashMap;

use sqlx::PgExecutor;

use crate::OutboxError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settlement {
    /// No event is owed: none was enqueued, or each was handled.
    Settled,
    /// At least one is waiting or under way.
    Awaited,
    /// Every one still owed is parked: none is handled until somebody releases it.
    GivenUp,
}

/// How far `subscriber` is with the events of `topic` found by the digest their payload names. An
/// event's own parking counts only until the subscriber has a delivery of it.
pub async fn settlement(
    executor: impl PgExecutor<'_>,
    topic: &str,
    subscriber: &str,
    digest: &str,
) -> Result<Settlement, OutboxError> {
    let owed = unsettled_among(executor, topic, subscriber, &[digest.to_owned()]).await?;
    Ok(owed.get(digest).copied().unwrap_or(Settlement::Settled))
}

/// [`settlement`] for each of `digests`; one absent from the answer is settled.
pub async fn unsettled_among(
    executor: impl PgExecutor<'_>,
    topic: &str,
    subscriber: &str,
    digests: &[String],
) -> Result<HashMap<String, Settlement>, OutboxError> {
    let owed = sqlx::query!(
        r#"SELECT owed.digest AS "digest!", bool_or(owed.parked_at IS NULL) AS "is_awaited!"
           FROM (
             SELECT o.payload ->> 'digest' AS digest, d.delivered_at,
                    CASE WHEN d.event_id IS NULL THEN o.parked_at ELSE d.parked_at END AS parked_at
             FROM outbox o
             LEFT JOIN LATERAL (
               SELECT event_id, parked_at, delivered_at FROM outbox_delivery
               WHERE event_id = o.id AND subscriber = $2
               OFFSET 0
             ) d ON true
             WHERE o.topic = $1 AND o.payload ->> 'digest' = ANY($3)
           ) owed
           WHERE owed.delivered_at IS NULL
           GROUP BY owed.digest"#,
        topic,
        subscriber,
        digests,
    )
    .fetch_all(executor)
    .await?;
    Ok(owed
        .into_iter()
        .map(|events| {
            let settlement = if events.is_awaited {
                Settlement::Awaited
            } else {
                Settlement::GivenUp
            };
            (events.digest, settlement)
        })
        .collect())
}
