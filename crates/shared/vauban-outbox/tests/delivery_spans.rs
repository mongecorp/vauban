//! Each delivery is one span an operator can follow to its outcome (#112, D-32).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use sqlx::PgPool;
use tracing_subscriber::layer::SubscriberExt;
use vauban_outbox::{Failure, Handler, Handling, Worker};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const LEASE: Duration = Duration::from_secs(60);
const SUBSCRIBER: &str = "composition";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

fn unique_topic() -> String {
    format!("test.{}", uuid::Uuid::now_v7().simple())
}

async fn enqueue(pool: &PgPool, topic: &str, payload: Value) {
    let mut transaction = pool.begin().await.expect("a transaction opens");
    vauban_outbox::enqueue(&mut transaction, topic, &payload)
        .await
        .expect("the event is enqueued");
    transaction.commit().await.expect("the transaction commits");
}

struct Accepting;

impl Handler for Accepting {
    fn handle<'a>(&'a self, _: &'a Value) -> Handling<'a> {
        Box::pin(async { Ok(()) })
    }
}

struct Failing;

impl Handler for Failing {
    fn handle<'a>(&'a self, _: &'a Value) -> Handling<'a> {
        Box::pin(async { Err(Failure::new("the extraction failed")) })
    }
}

/// Every field of every `delivery` span, as `name=value`, whether opened with it or recorded later.
#[derive(Clone, Default)]
struct DeliveryFields(Arc<Mutex<Vec<String>>>);

impl DeliveryFields {
    fn recorded(&self) -> String {
        self.0
            .lock()
            .expect("no test thread panics holding the fields")
            .join(" ")
    }
}

impl tracing::field::Visit for DeliveryFields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0
            .lock()
            .expect("no test thread panics holding the fields")
            .push(format!("{}={value:?}", field.name()));
    }
}

impl<S> tracing_subscriber::Layer<S> for DeliveryFields
where
    S: tracing::Subscriber + for<'lookup> tracing_subscriber::registry::LookupSpan<'lookup>,
{
    fn on_new_span(
        &self,
        attributes: &tracing::span::Attributes<'_>,
        _: &tracing::Id,
        _: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if attributes.metadata().name() == "delivery" {
            attributes.record(&mut self.clone());
        }
    }

    fn on_record(
        &self,
        span: &tracing::Id,
        values: &tracing::span::Record<'_>,
        context: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if context
            .span(span)
            .is_some_and(|span| span.name() == "delivery")
        {
            values.record(&mut self.clone());
        }
    }
}

async fn delivered_under_a_span(topic: &str, handler: impl Handler + 'static) -> String {
    let pool = pool().await;
    let fields = DeliveryFields::default();
    let _subscriber =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(fields.clone()));
    let worker = Worker::new(pool.clone(), LEASE).subscribe(topic, SUBSCRIBER, handler);
    enqueue(&pool, topic, json!({ "principal": "alice-secret" })).await;

    worker
        .deliver_next()
        .await
        .expect("the outbox is reachable");

    fields.recorded()
}

#[tokio::test]
async fn a_delivery_span_names_its_topic_subscriber_and_attempt() {
    let topic = unique_topic();

    let recorded = delivered_under_a_span(&topic, Accepting).await;

    assert!(recorded.contains(&format!("topic={topic}")), "{recorded}");
    assert!(recorded.contains("subscriber=composition"), "{recorded}");
    assert!(recorded.contains("attempt=1"), "{recorded}");
    assert!(recorded.contains("event_id="), "{recorded}");
}

#[tokio::test]
async fn a_handled_delivery_span_ends_handled() {
    let recorded = delivered_under_a_span(&unique_topic(), Accepting).await;

    assert!(recorded.contains("outcome=Handled"), "{recorded}");
}

#[tokio::test]
async fn a_failed_delivery_span_ends_retried() {
    let recorded = delivered_under_a_span(&unique_topic(), Failing).await;

    assert!(recorded.contains("outcome=Retried"), "{recorded}");
}

#[tokio::test]
async fn a_delivery_span_never_records_the_payload() {
    let recorded = delivered_under_a_span(&unique_topic(), Accepting).await;

    assert!(!recorded.contains("alice-secret"), "{recorded}");
}
