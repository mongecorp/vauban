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

/// How far `subscriber` is with the events of `topic` found by the digest their payload names.
pub async fn settlement(
    executor: impl PgExecutor<'_>,
    topic: &str,
    subscriber: &str,
    digest: &str,
) -> Result<Settlement, OutboxError> {
    let owed = sqlx::query!(
        r#"SELECT count(*) AS "all!",
                  count(*) FILTER (WHERE coalesce(d.parked_at, o.parked_at) IS NOT NULL)
                      AS "parked!"
           FROM outbox o
           LEFT JOIN outbox_delivery d ON d.event_id = o.id AND d.subscriber = $2
           WHERE o.topic = $1 AND o.payload ->> 'digest' = $3 AND d.delivered_at IS NULL"#,
        topic,
        subscriber,
        digest,
    )
    .fetch_one(executor)
    .await?;
    Ok(match owed.all {
        0 => Settlement::Settled,
        all if all == owed.parked => Settlement::GivenUp,
        _ => Settlement::Awaited,
    })
}
