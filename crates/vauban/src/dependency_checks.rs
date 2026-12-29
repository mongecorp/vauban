//! Whether the database and the durable store answer this process, asked now and then for `/metrics`.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use sqlx::PgPool;
use vauban_storage::infrastructure::s3::S3BlobStore;
use vauban_telemetry::{Kind, Sample};

const CHECK_PERIOD: Duration = Duration::from_secs(15);
/// How long an answer is waited for before it is taken as none.
const CHECK_PATIENCE: Duration = Duration::from_secs(5);

#[derive(sqlx::FromRow)]
struct DatabaseRoom {
    connections: i64,
    connections_limit: i64,
    size_bytes: i64,
}

/// What the last check of each found; nothing until the first has ended.
#[derive(Clone, Default)]
pub struct DependencyChecks(Arc<Mutex<Vec<Sample>>>);

impl DependencyChecks {
    pub fn samples(&self) -> Vec<Sample> {
        self.latest().clone()
    }

    pub async fn keep_checking(self, pool: PgPool, store: S3BlobStore) {
        loop {
            let (database, store) = tokio::join!(database_samples(&pool), store_samples(&store));
            *self.latest() = [database, store].concat();
            tokio::time::sleep(CHECK_PERIOD).await;
        }
    }

    fn latest(&self) -> std::sync::MutexGuard<'_, Vec<Sample>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

async fn database_samples(pool: &PgPool) -> Vec<Sample> {
    let asked = Instant::now();
    let answer = tokio::time::timeout(CHECK_PATIENCE, sqlx::query("SELECT 1").execute(pool)).await;
    let took = asked.elapsed();
    let is_answering = matches!(answer, Ok(Ok(_)));
    let mut samples = vec![answering(
        "vauban_database_answering",
        "1 when PostgreSQL answered this process's last check, 0 when it did not.",
        is_answering,
    )];
    if !is_answering {
        return samples;
    }
    samples.push(gauge(
        "vauban_database_answer_seconds",
        "Time PostgreSQL took to answer the last check, the wait for a connection included.",
        took.as_secs_f64(),
    ));
    match tokio::time::timeout(CHECK_PATIENCE, room(pool)).await {
        Ok(Ok(room)) => samples.extend([
            gauge(
                "vauban_database_connections",
                "Connections PostgreSQL holds, Vauban's and any other client's.",
                room.connections as f64,
            ),
            gauge(
                "vauban_database_connections_limit",
                "Connections PostgreSQL takes at most: its max_connections.",
                room.connections_limit as f64,
            ),
            gauge(
                "vauban_database_size_bytes",
                "Bytes Vauban's database takes on PostgreSQL's disk.",
                room.size_bytes as f64,
            ),
        ]),
        Ok(Err(error)) => tracing::warn!(%error, "how full the database is cannot be read"),
        Err(_) => tracing::warn!("how full the database is took too long to read"),
    }
    samples
}

async fn room(pool: &PgPool) -> Result<DatabaseRoom, sqlx::Error> {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM pg_stat_activity WHERE datname IS NOT NULL) AS connections,
                current_setting('max_connections')::bigint AS connections_limit,
                pg_database_size(current_database()) AS size_bytes",
    )
    .fetch_one(pool)
    .await
}

async fn store_samples(store: &S3BlobStore) -> Vec<Sample> {
    let reached = tokio::time::timeout(CHECK_PATIENCE, store.reach()).await;
    vec![answering(
        "vauban_store_answering",
        "1 when the durable store answered this process's last check and holds the bucket, 0 when not.",
        matches!(reached, Ok(Ok(()))),
    )]
}

fn answering(name: &'static str, help: &'static str, is_answering: bool) -> Sample {
    gauge(name, help, f64::from(u8::from(is_answering)))
}

fn gauge(name: &'static str, help: &'static str, value: f64) -> Sample {
    Sample {
        name,
        help,
        kind: Kind::Gauge,
        value,
        labels: Vec::new(),
    }
}
