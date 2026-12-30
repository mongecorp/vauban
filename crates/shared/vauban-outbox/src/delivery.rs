//! The consumer side: each subscriber of a topic claims its own delivery of an event under a
//! lease, and the event leaves the outbox once every subscriber has it.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;
use sqlx::PgPool;
use tracing::Instrument;
use uuid::Uuid;
use vauban_telemetry::{Kind, Sample};

use crate::OutboxError;
use crate::announcements::announce;

/// The attempts after which an event that keeps failing is parked.
pub const PARKED_AFTER: i32 = 10;

const FIRST_RETRY_AFTER: Duration = Duration::from_secs(10);
const LONGEST_RETRY_WAIT: Duration = Duration::from_secs(60 * 60);
const IDLE_POLL: Duration = Duration::from_secs(1);
/// How often deliveries are opened while others go out: what a new event waits at most to be seen.
const OPENED_EVERY: Duration = Duration::from_secs(1);
const PARKED_EVERY: Duration = Duration::from_secs(60);
/// Planned as it runs, and never event by event: statistics from an empty outbox outlive it.
const READING_IT_ONCE: &str =
    "BEGIN; SET LOCAL plan_cache_mode = force_custom_plan; SET LOCAL enable_nestloop = off";
/// Planned as it runs, and never by sorting every delivery, for the same reason.
const CLAIMING_IN_ORDER: &str =
    "BEGIN; SET LOCAL plan_cache_mode = force_custom_plan; SET LOCAL enable_sort = off";
const FIRST_BACKOFF: Duration = Duration::from_secs(1);
const LONGEST_BACKOFF: Duration = Duration::from_secs(30);
/// How long an event waits for a subscriber before it is parked: longer than any rollout.
pub const PARKED_UNSUBSCRIBED_AFTER: Duration = Duration::from_secs(60 * 60);

pub type Handling<'a> = Pin<Box<dyn Future<Output = Result<(), Failure>> + Send + 'a>>;

/// Reacts to the events of one topic. Delivery is at-least-once, so handling twice changes nothing.
pub trait Handler: Send + Sync {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a>;
}

/// Why a handler could not take a delivery, and whether a later attempt could.
#[derive(Debug, thiserror::Error)]
#[error("{reason}")]
pub struct Failure {
    reason: String,
    is_permanent: bool,
}

impl Failure {
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            is_permanent: false,
        }
    }

    /// A failure no retry can mend: the delivery is parked at once.
    pub fn permanent(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            is_permanent: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivered {
    Handled,
    Retried,
    Parked,
}

/// Delivers due events one at a time, once to each subscriber of their topic; replicas share the
/// outbox without sharing a delivery.
pub struct Worker {
    pool: PgPool,
    lease: Duration,
    handlers: HashMap<(String, &'static str), Arc<dyn Handler>>,
    unreachable: AtomicU64,
    opening: Round,
    parking: Round,
}

/// Work done every so often, however many deliveries go out meanwhile.
struct Round {
    every: Duration,
    last: Mutex<Option<Instant>>,
}

impl Round {
    fn new(every: Duration) -> Self {
        Self {
            every,
            last: Mutex::new(None),
        }
    }

    /// Whether it is time again, which starts the next wait.
    fn is_due(&self) -> bool {
        let mut last = self.last.lock().expect("no thread panics holding it");
        let is_due = last.is_none_or(|last| last.elapsed() >= self.every);
        if is_due {
            *last = Some(Instant::now());
        }
        is_due
    }
}

struct Claimed {
    event_id: Uuid,
    subscriber: String,
    topic: String,
    payload: Value,
    attempts: i32,
}

impl Worker {
    /// A worker whose claim on a delivery lasts `lease`, after which another may take it.
    pub fn new(pool: PgPool, lease: Duration) -> Self {
        Self {
            pool,
            lease,
            handlers: HashMap::new(),
            unreachable: AtomicU64::new(0),
            opening: Round::new(OPENED_EVERY),
            parking: Round::new(PARKED_EVERY),
        }
    }

    /// A subscriber takes one handler per topic: registering a second is a wiring mistake, refused
    /// at startup.
    pub fn subscribe(
        mut self,
        topic: &str,
        subscriber: &'static str,
        handler: impl Handler + 'static,
    ) -> Self {
        let previous = self
            .handlers
            .insert((topic.to_owned(), subscriber), Arc::new(handler));
        assert!(
            previous.is_none(),
            "`{subscriber}` already handles `{topic}`"
        );
        self
    }

    /// Delivers events until `stopping` completes, backing off while the outbox is unreachable. A
    /// delivery stopped mid-claim or mid-handler is released, so another worker takes it at once.
    pub async fn run_until(&self, stopping: impl Future<Output = ()>) {
        tokio::pin!(stopping);
        let mut backoff = FIRST_BACKOFF;
        loop {
            let claiming = self.claim_next();
            tokio::pin!(claiming);
            let next = tokio::select! {
                () = &mut stopping => return self.release_once_claimed(claiming).await,
                next = &mut claiming => next,
            };
            let pause = match next {
                Ok(None) => {
                    backoff = FIRST_BACKOFF;
                    IDLE_POLL
                }
                Ok(Some(claimed)) => {
                    let delivered = tokio::select! {
                        () = &mut stopping => return self.release(&claimed).await,
                        delivered = self.deliver_traced(&claimed) => delivered,
                    };
                    match delivered {
                        Ok(_) => {
                            backoff = FIRST_BACKOFF;
                            continue;
                        }
                        Err(error) => self.back_off(error, &mut backoff),
                    }
                }
                Err(error) => self.back_off(error, &mut backoff),
            };
            tokio::select! {
                () = &mut stopping => return,
                () = tokio::time::sleep(pause) => {}
            }
        }
    }

    /// Lets a claim already under way finish, then gives back what it claimed.
    async fn release_once_claimed(
        &self,
        claiming: impl Future<Output = Result<Option<Claimed>, OutboxError>>,
    ) {
        if let Ok(Some(claimed)) = claiming.await {
            self.release(&claimed).await;
        }
    }

    /// Counts and logs an unreachable outbox, and returns how long to wait before trying again.
    fn back_off(&self, error: OutboxError, backoff: &mut Duration) -> Duration {
        self.unreachable.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(%error, retry_in = ?*backoff, "the outbox cannot be reached");
        let pause = *backoff;
        *backoff = (*backoff * 2).min(LONGEST_BACKOFF);
        pause
    }

    /// How often delivery found the outbox unreachable, for Prometheus.
    pub fn samples(&self) -> Vec<Sample> {
        vec![Sample {
            name: "vauban_outbox_unreachable_total",
            help: "Times work could not reach the outbox and backed off before trying again.",
            kind: Kind::Counter,
            value: self.unreachable.load(Ordering::Relaxed) as f64,
            labels: Vec::new(),
        }]
    }

    /// Delivers the next due event to one of its subscribers, if there is one.
    pub async fn deliver_next(&self) -> Result<Option<Delivered>, OutboxError> {
        let Some(claimed) = self.claim_next().await? else {
            return Ok(None);
        };
        self.deliver_traced(&claimed).await.map(Some)
    }

    /// Claims the delivery due first. The whole outbox is looked over only every so often or when
    /// nothing is due, never for each delivery.
    async fn claim_next(&self) -> Result<Option<Claimed>, OutboxError> {
        if self.parking.is_due() {
            self.park_unsubscribed().await?;
        }
        if !self.opening.is_due()
            && let Some(claimed) = self.claim().await?
        {
            return Ok(Some(claimed));
        }
        self.open_deliveries().await?;
        self.claim().await
    }

    async fn deliver_traced(&self, claimed: &Claimed) -> Result<Delivered, OutboxError> {
        let span = tracing::info_span!(
            "delivery",
            topic = %claimed.topic,
            subscriber = %claimed.subscriber,
            event_id = %claimed.event_id,
            attempt = claimed.attempts,
            outcome = tracing::field::Empty,
        );
        let delivered = self.deliver(claimed).instrument(span.clone()).await?;
        span.record("outcome", tracing::field::debug(delivered));
        Ok(delivered)
    }

    /// Gives a claimed delivery back, its attempt uncounted and due now: consumers are idempotent.
    async fn release(&self, claimed: &Claimed) {
        let released = sqlx::query!(
            "UPDATE outbox_delivery SET attempts = attempts - 1, available_at = now()
             WHERE event_id = $1 AND subscriber = $2 AND attempts = $3",
            claimed.event_id,
            claimed.subscriber,
            claimed.attempts,
        )
        .execute(&self.pool)
        .await;
        if let Err(error) = released {
            tracing::warn!(%error, "a stopped delivery could not be released; it waits out its lease");
        }
    }

    async fn deliver(&self, claimed: &Claimed) -> Result<Delivered, OutboxError> {
        if claimed.attempts > PARKED_AFTER {
            let failure = "every attempt ended with its worker, before an outcome was recorded";
            return self.retry_or_park(claimed, failure, true).await;
        }
        let handler = self
            .handlers
            .iter()
            .find(|((topic, subscriber), _)| {
                *topic == claimed.topic && *subscriber == claimed.subscriber
            })
            .map(|(_, handler)| handler)
            .expect("only the deliveries of registered subscribers are claimed");
        let handled = tokio::time::timeout(self.deadline(), handler.handle(&claimed.payload)).await;
        match handled {
            Ok(Ok(())) => self.complete(claimed).await,
            Ok(Err(failure)) => {
                self.retry_or_park(claimed, &failure.reason, failure.is_permanent)
                    .await
            }
            Err(_) => {
                self.retry_or_park(claimed, "the handler outlasted its lease", false)
                    .await
            }
        }
    }

    /// The time a handler has, short of the lease so that its outcome is recorded inside it.
    fn deadline(&self) -> Duration {
        self.lease * 9 / 10
    }

    /// Each subscriber, with the topics it subscribes to.
    pub fn subscribers(&self) -> Vec<(&'static str, Vec<String>)> {
        let mut subscribers: Vec<(&'static str, Vec<String>)> = Vec::new();
        let mut subscriptions: Vec<_> = self.handlers.keys().collect();
        subscriptions.sort();
        for (topic, subscriber) in subscriptions {
            match subscribers.iter_mut().find(|(name, _)| name == subscriber) {
                Some((_, topics)) => topics.push(topic.clone()),
                None => subscribers.push((subscriber, vec![topic.clone()])),
            }
        }
        subscribers
    }

    /// The topics and subscribers this worker delivers to, as two parallel lists.
    fn subscriptions(&self) -> (Vec<String>, Vec<String>) {
        self.handlers
            .keys()
            .map(|(topic, subscriber)| (topic.clone(), (*subscriber).to_owned()))
            .unzip()
    }

    /// Opens a delivery for each subscriber of an event that has none yet, carrying over what a
    /// worker of the previous release already attempted. An event another worker removed
    /// meanwhile needs none, and the next poll opens what is still missing.
    async fn open_deliveries(&self) -> Result<(), OutboxError> {
        let (topics, subscribers) = self.subscriptions();
        let mut transaction = self.pool.begin_with(READING_IT_ONCE).await?;
        let opened = sqlx::query!(
            "INSERT INTO outbox_delivery
                 (event_id, subscriber, topic, attempts, available_at, parked_at, failure)
             SELECT o.id, s.subscriber, o.topic, o.attempts, o.available_at, o.parked_at, o.failure
             FROM outbox o
             JOIN unnest($1::text[], $2::text[]) AS s(topic, subscriber) ON s.topic = o.topic
             WHERE NOT EXISTS (
                 SELECT 1 FROM outbox_delivery d
                 WHERE d.event_id = o.id AND d.subscriber = s.subscriber
             )
             ON CONFLICT (event_id, subscriber) DO NOTHING",
            &topics,
            &subscribers,
        )
        .execute(&mut *transaction)
        .await;
        match opened {
            Err(sqlx::Error::Database(error)) if error.is_foreign_key_violation() => Ok(()),
            Err(error) => Err(error.into()),
            Ok(_) => Ok(transaction.commit().await?),
        }
    }

    /// Parks the events that waited past the grace since they fell due, on a topic none of this
    /// worker's subscribers takes: kept, never pending, and found parked by a subscriber added later.
    async fn park_unsubscribed(&self) -> Result<(), OutboxError> {
        let (topics, _) = self.subscriptions();
        let mut transaction = self.pool.begin_with(READING_IT_ONCE).await?;
        sqlx::query!(
            "UPDATE outbox o SET parked_at = now(), failure = 'no subscriber takes its topic'
             WHERE o.parked_at IS NULL
               AND greatest(o.enqueued_at, o.available_at) < now() - make_interval(secs => $2)
               AND NOT (o.topic = ANY($1))
               AND NOT EXISTS (SELECT 1 FROM outbox_delivery d WHERE d.event_id = o.id)",
            &topics,
            PARKED_UNSUBSCRIBED_AFTER.as_secs_f64(),
        )
        .execute(&mut *transaction)
        .await?;
        Ok(transaction.commit().await?)
    }

    async fn claim(&self) -> Result<Option<Claimed>, OutboxError> {
        let (topics, subscribers) = self.subscriptions();
        let mut transaction = self.pool.begin_with(CLAIMING_IN_ORDER).await?;
        let claimed = sqlx::query_as!(
            Claimed,
            r#"UPDATE outbox_delivery d
             SET attempts = d.attempts + 1, available_at = now() + make_interval(secs => $3)
             FROM outbox o
             WHERE o.id = d.event_id AND (d.event_id, d.subscriber) = (
                 SELECT event_id, subscriber FROM outbox_delivery
                 WHERE delivered_at IS NULL AND parked_at IS NULL AND available_at <= now()
                   AND (topic, subscriber) IN (
                       SELECT * FROM unnest($1::text[], $2::text[])
                   )
                 ORDER BY available_at
                 FOR UPDATE SKIP LOCKED
                 LIMIT 1
             )
             RETURNING d.event_id, d.subscriber, o.topic, o.payload, d.attempts"#,
            &topics,
            &subscribers,
            self.lease.as_secs_f64(),
        )
        .fetch_optional(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(claimed)
    }

    /// Marks the delivery done, and removes the event once every subscriber of its topic has it.
    async fn complete(&self, claimed: &Claimed) -> Result<Delivered, OutboxError> {
        let subscribers: Vec<String> = self
            .handlers
            .keys()
            .filter(|(topic, _)| *topic == claimed.topic)
            .map(|(_, subscriber)| (*subscriber).to_owned())
            .collect();
        let mut transaction = self.pool.begin().await?;
        sqlx::query!(
            "SELECT id FROM outbox WHERE id = $1 FOR UPDATE",
            claimed.event_id
        )
        .fetch_optional(&mut *transaction)
        .await?;
        sqlx::query!(
            "UPDATE outbox_delivery SET delivered_at = now()
             WHERE event_id = $1 AND subscriber = $2 AND attempts = $3",
            claimed.event_id,
            claimed.subscriber,
            claimed.attempts,
        )
        .execute(&mut *transaction)
        .await?;
        sqlx::query!(
            "DELETE FROM outbox WHERE id = $1 AND $2::text[] <@ ARRAY(
                 SELECT subscriber FROM outbox_delivery
                 WHERE event_id = $1 AND delivered_at IS NOT NULL
             )",
            claimed.event_id,
            &subscribers,
        )
        .execute(&mut *transaction)
        .await?;
        announce(&mut transaction, &claimed.payload).await?;
        transaction.commit().await?;
        Ok(Delivered::Handled)
    }

    async fn retry_or_park(
        &self,
        claimed: &Claimed,
        failure: &str,
        is_permanent: bool,
    ) -> Result<Delivered, OutboxError> {
        if is_permanent || claimed.attempts >= PARKED_AFTER {
            tracing::warn!(
                topic = %claimed.topic,
                subscriber = %claimed.subscriber,
                event = %claimed.event_id,
                attempts = claimed.attempts,
                failure,
                "delivery parked"
            );
            let mut transaction = self.pool.begin().await?;
            sqlx::query!(
                "UPDATE outbox_delivery SET parked_at = now(), failure = $4
                 WHERE event_id = $1 AND subscriber = $2 AND attempts = $3",
                claimed.event_id,
                claimed.subscriber,
                claimed.attempts,
                failure,
            )
            .execute(&mut *transaction)
            .await?;
            announce(&mut transaction, &claimed.payload).await?;
            transaction.commit().await?;
            return Ok(Delivered::Parked);
        }
        sqlx::query!(
            "UPDATE outbox_delivery SET available_at = now() + make_interval(secs => $4), failure = $5
             WHERE event_id = $1 AND subscriber = $2 AND attempts = $3",
            claimed.event_id,
            claimed.subscriber,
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
