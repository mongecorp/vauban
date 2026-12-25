//! The transactional outbox: an event is written in the caller's transaction, or not at all.

mod announcements;
mod backlog;
mod delivery;
mod settlement;

pub use announcements::{ANNOUNCED, Announced, Announcements};
pub use backlog::{Backlog, backlog};
pub use delivery::{
    Delivered, Failure, Handler, Handling, PARKED_AFTER, PARKED_UNSUBSCRIBED_AFTER, Worker,
};
pub use settlement::{Settlement, settlement, unsettled_about, unsettled_among};

use serde::Serialize;
use sqlx::PgConnection;

/// Records `payload` under `topic`, to be delivered once the caller's transaction commits.
pub async fn enqueue(
    transaction: &mut PgConnection,
    topic: &str,
    payload: &impl Serialize,
) -> Result<(), OutboxError> {
    sqlx::query!(
        "INSERT INTO outbox (id, topic, payload) VALUES ($1, $2, $3)",
        uuid::Uuid::now_v7(),
        topic,
        serde_json::to_value(payload)?,
    )
    .execute(transaction)
    .await?;
    Ok(())
}

/// Records an event in the caller's transaction, delivered no sooner than `due`.
pub async fn enqueue_at(
    transaction: &mut PgConnection,
    topic: &str,
    payload: &impl Serialize,
    due: time::OffsetDateTime,
) -> Result<(), OutboxError> {
    sqlx::query!(
        "INSERT INTO outbox (id, topic, payload, available_at) VALUES ($1, $2, $3, $4)",
        uuid::Uuid::now_v7(),
        topic,
        serde_json::to_value(payload)?,
        due,
    )
    .execute(transaction)
    .await?;
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum OutboxError {
    #[error("the event cannot be serialised: {0}")]
    Unserialisable(#[from] serde_json::Error),
    #[error("the outbox is unavailable: {0}")]
    Unavailable(#[from] sqlx::Error),
}
