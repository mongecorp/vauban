//! Whether a subscriber still owes the handling of an event. An event is deleted only once every
//! subscriber has settled it, so one no longer kept is owed by nobody.

use sqlx::PgExecutor;

use crate::OutboxError;

/// Whether `subscriber` has yet to handle an event of `topic` whose payload's `field` is `value`:
/// waiting, under way, or parked.
pub async fn is_owed(
    executor: impl PgExecutor<'_>,
    topic: &str,
    subscriber: &str,
    field: &str,
    value: &str,
) -> Result<bool, OutboxError> {
    let owed = sqlx::query_scalar!(
        r#"SELECT EXISTS (
             SELECT 1 FROM outbox o
             WHERE o.topic = $1 AND o.payload ->> $3::text = $4
               AND NOT EXISTS (
                 SELECT 1 FROM outbox_delivery d
                 WHERE d.event_id = o.id AND d.subscriber = $2 AND d.delivered_at IS NOT NULL
               )
           ) AS "is_owed!""#,
        topic,
        subscriber,
        field,
        value,
    )
    .fetch_one(executor)
    .await?;
    Ok(owed)
}
