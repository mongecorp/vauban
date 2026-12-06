//! The consumer side: due events are claimed under a lease and handed to their topic's handler.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

use crate::OutboxError;

/// The attempts after which an event that keeps failing is parked.
pub const PARKED_AFTER: i32 = 10;

const FIRST_RETRY_AFTER: Duration = Duration::from_secs(10);
const LONGEST_RETRY_WAIT: Duration = Duration::from_secs(60 * 60);
const IDLE_POLL: Duration = Duration::from_secs(1);

pub type Handling<'a> = Pin<Box<dyn Future<Output = Result<(), Failure>> + Send + 'a>>;

/// Reacts to the events of one topic. Delivery is at-least-once, so handling twice changes nothing.
pub trait Handler: Send + Sync {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a>;
}

/// Why a handler could not take a delivery.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Failure(String);

impl Failure {
    pub fn new(reason: impl Into<String>) -> Self {
        Self(reason.into())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivered {
    Handled,
    Retried,
    Parked,
}

/// Delivers due events one at a time; replicas share the outbox without sharing an event.
pub struct Worker {
    pool: PgPool,
    lease: Duration,
    handlers: HashMap<String, Arc<dyn Handler>>,
}

struct Claimed {
    id: Uuid,
    topic: String,
    payload: Value,
    attempts: i32,
}

impl Worker {
    /// A worker whose claim on an event lasts `lease`, after which another may take it.
    pub fn new(pool: PgPool, lease: Duration) -> Self {
        Self {
            pool,
            lease,
            handlers: HashMap::new(),
        }
    }

    /// A topic has one consumer: registering a second is a wiring mistake, refused at startup.
    pub fn handle(mut self, topic: &str, handler: impl Handler + 'static) -> Self {
        let previous = self.handlers.insert(topic.to_owned(), Arc::new(handler));
        assert!(previous.is_none(), "topic `{topic}` already has a handler");
        self
    }

    /// Delivers events until the outbox cannot be reached.
    pub async fn run(&self) -> Result<(), OutboxError> {
        loop {
            if self.deliver_next().await?.is_none() {
                tokio::time::sleep(IDLE_POLL).await;
            }
        }
    }

    /// Delivers the next due event of a handled topic, if there is one.
    pub async fn deliver_next(&self) -> Result<Option<Delivered>, OutboxError> {
        let Some(claimed) = self.claim().await? else {
            return Ok(None);
        };
        let handler = self
            .handlers
            .get(&claimed.topic)
            .expect("only the topics of registered handlers are claimed");
        let handled = tokio::time::timeout(self.deadline(), handler.handle(&claimed.payload)).await;
        let delivered = match handled {
            Ok(Ok(())) => self.forget(&claimed).await?,
            Ok(Err(failure)) => self.retry_or_park(&claimed, &failure.to_string()).await?,
            Err(_) => {
                self.retry_or_park(&claimed, "the handler outlasted its lease")
                    .await?
            }
        };
        Ok(Some(delivered))
    }

    /// The time a handler has, short of the lease so that its outcome is recorded inside it.
    fn deadline(&self) -> Duration {
        self.lease * 9 / 10
    }

    async fn claim(&self) -> Result<Option<Claimed>, OutboxError> {
        let topics: Vec<String> = self.handlers.keys().cloned().collect();
        let claimed = sqlx::query_as!(
            Claimed,
            "UPDATE outbox
             SET attempts = attempts + 1, available_at = now() + make_interval(secs => $2)
             WHERE id = (
                 SELECT id FROM outbox
                 WHERE parked_at IS NULL AND available_at <= now() AND topic = ANY($1)
                 ORDER BY available_at
                 FOR UPDATE SKIP LOCKED
                 LIMIT 1
             )
             RETURNING id, topic, payload, attempts",
            &topics,
            self.lease.as_secs_f64(),
        )
        .fetch_optional(&self.pool)
        .await?;
        Ok(claimed)
    }

    async fn forget(&self, claimed: &Claimed) -> Result<Delivered, OutboxError> {
        sqlx::query!(
            "DELETE FROM outbox WHERE id = $1 AND attempts = $2",
            claimed.id,
            claimed.attempts,
        )
        .execute(&self.pool)
        .await?;
        Ok(Delivered::Handled)
    }

    async fn retry_or_park(
        &self,
        claimed: &Claimed,
        failure: &str,
    ) -> Result<Delivered, OutboxError> {
        if claimed.attempts >= PARKED_AFTER {
            sqlx::query!(
                "UPDATE outbox SET parked_at = now(), failure = $3 WHERE id = $1 AND attempts = $2",
                claimed.id,
                claimed.attempts,
                failure,
            )
            .execute(&self.pool)
            .await?;
            return Ok(Delivered::Parked);
        }
        sqlx::query!(
            "UPDATE outbox SET available_at = now() + make_interval(secs => $3), failure = $4
             WHERE id = $1 AND attempts = $2",
            claimed.id,
            claimed.attempts,
            retry_wait(claimed.attempts).as_secs_f64(),
            failure,
        )
        .execute(&self.pool)
        .await?;
        Ok(Delivered::Retried)
    }
}

/// Doubles from the first wait with every failed attempt, up to the longest.
fn retry_wait(attempts: i32) -> Duration {
    let doublings = attempts.saturating_sub(1).clamp(0, 16) as u32;
    FIRST_RETRY_AFTER
        .saturating_mul(1 << doublings)
        .min(LONGEST_RETRY_WAIT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waits_ten_seconds_after_the_first_failure() {
        assert_eq!(retry_wait(1), Duration::from_secs(10));
    }

    #[test]
    fn doubles_the_wait_with_every_failure() {
        assert_eq!(retry_wait(4), Duration::from_secs(80));
    }

    #[test]
    fn never_waits_longer_than_an_hour() {
        assert_eq!(retry_wait(PARKED_AFTER * 3), LONGEST_RETRY_WAIT);
    }
}
