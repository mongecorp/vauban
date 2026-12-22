//! How far a subscriber is with the events naming something. An event is deleted only once every
//! subscriber has settled it, so one no longer kept is owed by nobody.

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
    let events = sqlx::query!(
        r#"WITH owed AS (
             SELECT o.id, o.parked_at FROM outbox o
             WHERE o.topic = $1 AND o.payload ->> 'digest' = $3
               AND NOT EXISTS (
                 SELECT 1 FROM outbox_delivery d
                 WHERE d.event_id = o.id AND d.subscriber = $2 AND d.delivered_at IS NOT NULL
               )
           ), opened AS (
             SELECT d.event_id, d.parked_at FROM outbox_delivery d
             WHERE d.subscriber = $2 AND d.event_id IN (SELECT id FROM owed)
           )
           SELECT EXISTS (SELECT 1 FROM owed) AS "is_owed!",
                  EXISTS (SELECT 1 FROM opened WHERE parked_at IS NULL)
                  OR EXISTS (
                    SELECT 1 FROM owed
                    WHERE parked_at IS NULL AND id NOT IN (SELECT event_id FROM opened)
                  ) AS "is_awaited!""#,
        topic,
        subscriber,
        digest,
    )
    .fetch_one(executor)
    .await?;
    Ok(match (events.is_owed, events.is_awaited) {
        (false, _) => Settlement::Settled,
        (true, true) => Settlement::Awaited,
        (true, false) => Settlement::GivenUp,
    })
}
