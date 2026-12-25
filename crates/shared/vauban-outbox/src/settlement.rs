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
///
/// `OFFSET 0` keeps each digest looked up by itself: asked for together, PostgreSQL 14 reads every
/// event of the topic.
pub async fn unsettled_among(
    executor: impl PgExecutor<'_>,
    topic: &str,
    subscriber: &str,
    digests: &[String],
) -> Result<HashMap<String, Settlement>, OutboxError> {
    let owed = sqlx::query!(
        r#"SELECT asked.digest AS "digest!",
                  bool_or(CASE WHEN d.is_opened THEN d.parked_at ELSE o.parked_at END IS NULL)
                      AS "is_awaited!"
           FROM unnest($3::text[]) AS asked(digest)
           CROSS JOIN LATERAL (
             SELECT id, parked_at FROM outbox
             WHERE topic = $1 AND payload ->> 'digest' = asked.digest
             OFFSET 0
           ) o
           CROSS JOIN LATERAL (
             SELECT count(*) > 0 AS is_opened, max(parked_at) AS parked_at,
                    count(delivered_at) > 0 AS is_delivered
             FROM outbox_delivery
             WHERE event_id = o.id AND subscriber = $2
           ) d
           WHERE NOT d.is_delivered
           GROUP BY asked.digest"#,
        topic,
        subscriber,
        digests,
    )
    .fetch_all(executor)
    .await?;
    Ok(owed
        .into_iter()
        .map(|events| (events.digest, settled(events.is_awaited)))
        .collect())
}

/// [`unsettled_among`] for the events of `topic` found by the artefact their payload names.
pub async fn unsettled_about(
    executor: impl PgExecutor<'_>,
    topic: &str,
    subscriber: &str,
    artefacts: &[String],
) -> Result<HashMap<String, Settlement>, OutboxError> {
    let owed = sqlx::query!(
        r#"SELECT asked.artefact AS "artefact!",
                  bool_or(CASE WHEN d.is_opened THEN d.parked_at ELSE o.parked_at END IS NULL)
                      AS "is_awaited!"
           FROM unnest($3::text[]) AS asked(artefact)
           CROSS JOIN LATERAL (
             SELECT id, parked_at FROM outbox
             WHERE topic = $1 AND payload ->> 'artefact' = asked.artefact
             OFFSET 0
           ) o
           CROSS JOIN LATERAL (
             SELECT count(*) > 0 AS is_opened, max(parked_at) AS parked_at,
                    count(delivered_at) > 0 AS is_delivered
             FROM outbox_delivery
             WHERE event_id = o.id AND subscriber = $2
           ) d
           WHERE NOT d.is_delivered
           GROUP BY asked.artefact"#,
        topic,
        subscriber,
        artefacts,
    )
    .fetch_all(executor)
    .await?;
    Ok(owed
        .into_iter()
        .map(|events| (events.artefact, settled(events.is_awaited)))
        .collect())
}

fn settled(is_awaited: bool) -> Settlement {
    match is_awaited {
        true => Settlement::Awaited,
        false => Settlement::GivenUp,
    }
}
