//! What settling a delivery tells every process that listens.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::PgListener;
use uuid::Uuid;
use vauban_outbox::{ANNOUNCED, Announced, Announcements, Failure, Handler, Handling, Worker};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const LEASE: Duration = Duration::from_secs(60);
/// Past this an announcement never comes: only a failing spec waits so long.
const NEVER_HEARD: Duration = Duration::from_secs(20);

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned())
}

async fn pool() -> PgPool {
    PgPool::connect(&database_url())
        .await
        .expect("the migrated database `just up` starts")
}

fn unique(name: &str) -> String {
    format!("{name}{}", Uuid::now_v7().simple())
}

/// Handles as told: done, failing for now, or for good.
#[derive(Clone, Copy)]
enum Outcome {
    Done,
    Failing,
    GivingUp,
}

impl Handler for Outcome {
    fn handle<'a>(&'a self, _: &'a Value) -> Handling<'a> {
        Box::pin(async {
            match self {
                Outcome::Done => Ok(()),
                Outcome::Failing => Err(Failure::new("not now")),
                Outcome::GivingUp => Err(Failure::permanent("never")),
            }
        })
    }
}

/// Delivers one event carrying `payload` to a subscriber that handles it as `outcome` says.
async fn delivered(pool: &PgPool, payload: Value, outcome: Outcome) {
    let topic = unique("test.");
    let mut transaction = pool.begin().await.expect("a transaction");
    vauban_outbox::enqueue(&mut transaction, &topic, &payload)
        .await
        .expect("the event is enqueued");
    transaction.commit().await.expect("the event is kept");
    Worker::new(pool.clone(), LEASE)
        .subscribe(&topic, "one", outcome)
        .deliver_next()
        .await
        .expect("the outbox is reachable");
}

async fn about(pool: &PgPool, digest: &str, outcome: Outcome) {
    delivered(pool, json!({ "digest": digest }), outcome).await;
}

async fn listener() -> PgListener {
    let mut listener = PgListener::connect(&database_url())
        .await
        .expect("a connection to listen on");
    listener.listen(ANNOUNCED).await.expect("it listens");
    listener
}

/// The first of `digests` announced: other specs' are heard too.
async fn first_heard(listener: &mut PgListener, digests: [&str; 2]) -> String {
    tokio::time::timeout(NEVER_HEARD, async {
        loop {
            let heard = listener.recv().await.expect("a connection that listens");
            if digests.contains(&heard.payload()) {
                return heard.payload().to_owned();
            }
        }
    })
    .await
    .expect("an announcement about one of them")
}

#[tokio::test]
async fn a_delivery_handled_announces_the_digest_its_event_names() {
    let (pool, mut listener) = (pool().await, listener().await);
    let digest = unique("sha256:");

    about(&pool, &digest, Outcome::Done).await;

    assert_eq!(first_heard(&mut listener, [&digest, ""]).await, digest);
}

#[tokio::test]
async fn a_delivery_parked_announces_the_digest_its_event_names() {
    let (pool, mut listener) = (pool().await, listener().await);
    let digest = unique("sha256:");

    about(&pool, &digest, Outcome::GivingUp).await;

    assert_eq!(first_heard(&mut listener, [&digest, ""]).await, digest);
}

#[tokio::test]
async fn a_delivery_to_be_retried_announces_nothing() {
    let (pool, mut listener) = (pool().await, listener().await);
    let (retried, handled) = (unique("sha256:"), unique("sha256:"));

    about(&pool, &retried, Outcome::Failing).await;
    about(&pool, &handled, Outcome::Done).await;

    assert_eq!(
        first_heard(&mut listener, [&retried, &handled]).await,
        handled
    );
}

async fn looks(waiting: &mut Announced) {
    tokio::time::timeout(NEVER_HEARD, waiting.look())
        .await
        .expect("a reason to look");
}

/// Announcements heard under a connection of their own, named so a spec can cut it.
struct Heard {
    announcements: Arc<Announcements>,
    connection: String,
    _stop: tokio::sync::oneshot::Sender<()>,
}

/// Listening already: what waits is told to look once the connection listens.
async fn hearing() -> Heard {
    let connection = unique("announcements-");
    let announcements = Arc::new(Announcements::default());
    let (stop, stopping) = tokio::sync::oneshot::channel::<()>();
    let mut connected = announcements.about("any");
    let (heard, url) = (
        Arc::clone(&announcements),
        format!("{}?application_name={connection}", database_url()),
    );
    tokio::spawn(async move {
        heard
            .listen_until(&url, async {
                let _ = stopping.await;
            })
            .await;
    });
    looks(&mut connected).await;
    Heard {
        announcements,
        connection,
        _stop: stop,
    }
}

/// Whether `waiting` has something to look at now.
async fn is_woken(waiting: &mut Announced) -> bool {
    tokio::time::timeout(Duration::ZERO, waiting.look())
        .await
        .is_ok()
}

#[tokio::test]
async fn whoever_waits_on_a_digest_is_woken_once_a_delivery_about_it_is_settled() {
    let (pool, heard) = (pool().await, hearing().await);
    let digest = unique("sha256:");
    let mut waiting = heard.announcements.about(&digest);

    about(&pool, &digest, Outcome::Done).await;

    looks(&mut waiting).await;
}

#[tokio::test]
async fn whoever_waits_on_a_digest_is_not_woken_by_another() {
    let (pool, heard) = (pool().await, hearing().await);
    let (one, other) = (unique("sha256:"), unique("sha256:"));
    let (mut waiting, mut other_waiting) = (
        heard.announcements.about(&one),
        heard.announcements.about(&other),
    );

    about(&pool, &other, Outcome::Done).await;
    looks(&mut other_waiting).await;

    assert!(!is_woken(&mut waiting).await);
}

#[tokio::test]
async fn everyone_waiting_on_a_digest_is_woken() {
    let (pool, heard) = (pool().await, hearing().await);
    let digest = unique("sha256:");
    let (mut one, mut two) = (
        heard.announcements.about(&digest),
        heard.announcements.about(&digest),
    );

    about(&pool, &digest, Outcome::Done).await;

    looks(&mut one).await;
    looks(&mut two).await;
}

#[tokio::test]
async fn whoever_waits_looks_again_once_a_lost_connection_listens_anew_then_hears_the_next() {
    let (pool, heard) = (pool().await, hearing().await);
    let digest = unique("sha256:");
    let mut waiting = heard.announcements.about(&digest);

    sqlx::query(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = $1",
    )
    .bind(&heard.connection)
    .execute(&pool)
    .await
    .expect("the connection is cut");
    looks(&mut waiting).await;
    about(&pool, &digest, Outcome::Done).await;

    looks(&mut waiting).await;
}
