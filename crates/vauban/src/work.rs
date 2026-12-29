//! `vauban work`: delivers outbox events to the contexts that react to them, and exports the backlog.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use time::OffsetDateTime;
use vauban_identity::infrastructure::audit::PostgresAudit;
use vauban_intel::application::feed_age;
use vauban_intel::infrastructure::postgres::{PostgresAdvisorySets, PostgresExposures};
use vauban_outbox::Worker;
use vauban_storage::infrastructure::custody::Custody;
use vauban_telemetry::Sample;

use crate::connections;
use crate::contexts::composition::ExtractionSettings;
use crate::contexts::provenance::SignatureSettings;
use crate::contexts::registry::{NpmUpstreamSettings, OciUpstreamSettings};
use crate::contexts::storage::DurableSettings;
use crate::contexts::{composition, intel, policy, provenance, registry};
use crate::dependency_checks::DependencyChecks;
use crate::termination::termination;

/// How long a delivery holds its event before another `work` replica may take it.
const DELIVERY_LEASE: Duration = Duration::from_secs(15 * 60);

/// How often `work` reads the outbox backlog it exports.
const BACKLOG_PERIOD: Duration = Duration::from_secs(10);
const BACKLOG_UNPOISONED: &str = "no thread panics while holding the backlog";

#[derive(clap::Args)]
pub struct Settings {
    #[arg(long, env = "VAUBAN_LISTEN", default_value = "0.0.0.0:8080")]
    listen: SocketAddr,
    #[command(flatten)]
    durable: DurableSettings,
    #[command(flatten)]
    extraction: ExtractionSettings,
    /// The audit record a lapsed waiver is recorded in, as the role that can only insert and
    /// read it.
    #[arg(long, env = "VAUBAN_AUDIT_DATABASE_URL", hide_env_values = true)]
    audit_database_url: String,
    #[command(flatten)]
    oci_upstream: OciUpstreamSettings,
    #[command(flatten)]
    npm_upstream: NpmUpstreamSettings,
    #[command(flatten)]
    signatures: SignatureSettings,
}

/// Each outbox subscriber `work` delivers to, with its topics, as `Worker::subscribers` lists them:
/// what serve reads the outbox age of.
pub fn outbox_subscribers() -> Vec<(&'static str, Vec<String>)> {
    [
        composition::SUBSCRIPTION,
        intel::SUBSCRIPTION,
        policy::deliveries::SUBSCRIPTION,
        provenance::SUBSCRIPTION,
        registry::SUBSCRIPTION,
    ]
    .into_iter()
    .map(|(subscriber, topics)| (subscriber, topics.iter().map(ToString::to_string).collect()))
    .collect()
}

pub async fn work(settings: Settings) -> Result<(), Box<dyn std::error::Error>> {
    let signatures = settings.signatures.checks()?;
    let durable = settings.durable;
    let pool = durable.pool_of(connections::WORK).await?;
    let audit = PostgresAudit::new(
        PgPoolOptions::new()
            .max_connections(connections::WORK_AUDIT)
            .connect(&settings.audit_database_url)
            .await?,
    );
    let manifests = durable.manifests();
    let store_requests = durable.store.requests.clone();
    let checks = DependencyChecks::default();
    let checked = checks
        .clone()
        .keep_checking(pool.clone(), durable.store.clone().store()?);
    let custody = Arc::new(Custody::new(durable.store()?, pool.clone()));

    let worker = Worker::new(pool.clone(), DELIVERY_LEASE);
    let worker = composition::subscribed(worker, &pool, &custody, &settings.extraction);
    let worker = provenance::subscribed(worker, &pool, &custody, signatures);
    let worker = intel::subscribed(worker, &pool);
    let worker = registry::subscribed(
        worker,
        &pool,
        custody,
        &settings.oci_upstream,
        &settings.npm_upstream,
    )?;
    let worker = Arc::new(policy::deliveries::subscribed(
        worker, &pool, &manifests, audit,
    ));

    let subscribers = worker.subscribers();
    assert_eq!(
        subscribers,
        outbox_subscribers(),
        "serve reads the outbox age of every subscriber work delivers to"
    );
    let backlog = Arc::new(Mutex::new(observed_samples(&pool, &subscribers).await?));
    let listener = tokio::net::TcpListener::bind(settings.listen).await?;
    let stopping = termination();
    println!("vauban work listening on {}", listener.local_addr()?);
    let (observed, delivering) = (backlog.clone(), worker.clone());
    let metrics = axum::serve(
        listener,
        vauban_api::metrics(move || {
            let mut samples = observed.lock().expect(BACKLOG_UNPOISONED).clone();
            samples.extend(delivering.samples());
            samples.extend(checks.samples());
            samples.extend(store_requests.samples());
            samples
        }),
    );
    tokio::select! {
        () = worker.run_until(stopping) => {}
        () = observe_backlog(pool.clone(), subscribers, backlog) => {}
        () = checked => {}
        () = intel::keep_exposures_counted(PostgresExposures::new(pool)) => {}
        served = metrics => served?,
    }
    Ok(())
}

/// Refreshes the backlog it exports; while the database is unreachable, the last reading stands.
async fn observe_backlog(
    pool: PgPool,
    subscribers: Vec<(&'static str, Vec<String>)>,
    latest: Arc<Mutex<Vec<Sample>>>,
) {
    loop {
        tokio::time::sleep(BACKLOG_PERIOD).await;
        match observed_samples(&pool, &subscribers).await {
            Ok(samples) => *latest.lock().expect(BACKLOG_UNPOISONED) = samples,
            Err(error) => tracing::warn!(%error, "the outbox backlog cannot be read"),
        }
    }
}

/// The outbox backlog, and how stale the stalest advisory feed is.
/// The backlog of each subscriber, by the topics it subscribes to, and the advisory feeds' age.
async fn observed_samples(
    pool: &PgPool,
    subscribers: &[(&'static str, Vec<String>)],
) -> Result<Vec<Sample>, Box<dyn std::error::Error>> {
    let mut samples = Vec::new();
    for (subscriber, topics) in subscribers {
        samples.extend(
            vauban_outbox::backlog(pool, subscriber, topics)
                .await?
                .samples(),
        );
    }
    let sets = PostgresAdvisorySets::new(pool.clone());
    samples.extend(feed_age(&sets, OffsetDateTime::now_utc()).await?);
    Ok(samples)
}
