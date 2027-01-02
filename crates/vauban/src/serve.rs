//! `vauban serve`: the registry protocols and the screens' APIs, on one listener.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::sync::watch;
use vauban_api::{ApiHome, AuthorisedAdministration};
use vauban_identity::domain::RegistryHost;
use vauban_identity::infrastructure::audit::{PostgresAudit, PostgresAuditRecords};
use vauban_long_reads::{READ_LIMIT, stopping_reads_after};
use vauban_outbox::Announcements;
use vauban_policy::application::keep_flushing_hourly_pulls;
use vauban_policy::infrastructure::postgres::{PostgresUnavailablePulls, PostgresUnevaluatedPulls};
use vauban_registry::application::keep_flushing;
use vauban_registry::infrastructure::postgres::PostgresPullLog;
use vauban_storage::application::{HourlyCacheSignals, keep_flushing_cache_signals};
use vauban_storage::infrastructure::PostgresCacheSignals;

use crate::admitted_requests::{HANDLED_AT_ONCE, admitting};
use crate::contexts::Screens;
use crate::contexts::identity::screens::SignIn;
use crate::contexts::identity::{IdentitySettings, bearers};
use crate::contexts::registry::protocols::{CountedPulls, ObservedCache, protocols};
use crate::contexts::registry::{RegistrySettings, required};
use crate::contexts::{composition, identity, intel, policy, provenance, registry, storage};
use crate::npm_documents_in_turn::asking_npm_documents_in_turn;
use crate::openapi::contexts_openapi;
use crate::retried_requests::saying_when_to_retry;
use crate::stalled_connections::{DEFAULT_STALL_LIMIT, serve_until};
use crate::termination::termination;
use crate::work::outbox_subscribers;
use crate::{connections, frame, home, overview};

/// How often serve writes the pulls it held.
const PULL_FLUSH_PERIOD: Duration = Duration::from_secs(60);

#[derive(clap::Args)]
pub struct Settings {
    #[arg(long, env = "VAUBAN_LISTEN", default_value = "0.0.0.0:8080")]
    listen: SocketAddr,
    /// How long a connection may go without progress, receiving a request or sending an
    /// answer, before it is closed.
    #[arg(
        long,
        env = "VAUBAN_STALLED_CONNECTION_SECONDS",
        default_value_t = DEFAULT_STALL_LIMIT.as_secs(),
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    stalled_connection_seconds: u64,
    /// How old, in hours, the oldest feed's advisories may be before the Overview says so; the
    /// chart's alert waits as long.
    #[arg(
        long,
        env = "VAUBAN_ADVISORY_STALE_AFTER_HOURS",
        default_value_t = 24,
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    advisory_stale_after_hours: u32,
    #[command(flatten)]
    registry: RegistrySettings,
    #[command(flatten)]
    identity: IdentitySettings,
}

pub async fn serve(settings: Settings) -> Result<(), Box<dyn std::error::Error>> {
    let Settings {
        listen,
        stalled_connection_seconds,
        advisory_stale_after_hours,
        registry,
        identity,
    } = settings;
    let mut app: Router = vauban_api::router(contexts_openapi());
    let mut home = vauban_api::home_router(ApiHome::default());
    if registry.oci_enabled && registry.durable.database_url.is_none() {
        return Err(required(None, "DATABASE_URL").unwrap_err().into());
    }
    let counted = CountedPulls::default();
    let answers = Arc::new(vauban_api::Answers::default());
    let mut logs = None;
    let announcements = Arc::new(Announcements::default());
    let announcing_database = registry
        .durable
        .database_url
        .clone()
        .filter(|_| registry.oci_enabled);
    if registry.durable.database_url.is_some() {
        let proxies = identity.trusted_proxies.clone();
        let public_url = identity.public_url.clone();
        let pool = registry.durable.pool_of(connections::SCREENS).await?;
        let reads = registry
            .durable
            .reading_pool_of(connections::SCREENS_READS)
            .await?;
        let lifetime = identity.lifetime.lifetime();
        app = app.merge(composition::lineage(&pool, &reads, lifetime));
        let feeds_stale_after = Duration::from_secs(u64::from(advisory_stale_after_hours) * 3600);
        let (routes, offered) =
            screens(&pool, reads, &registry, identity, feeds_stale_after).await?;
        app = app.merge(routes);
        home = offered;
        if registry.oci_enabled {
            let (protocols, observed) = protocols(
                registry,
                proxies,
                public_url,
                counted.clone(),
                announcements.clone(),
                lifetime,
                answers.clone(),
            )
            .await?;
            app = app.merge(protocols);
            logs = Some(PullLogs {
                pulls: PostgresPullLog::new(pool.clone()),
                unevaluated: PostgresUnevaluatedPulls::new(pool.clone()),
                unavailable: PostgresUnavailablePulls::new(pool.clone()),
                cache_signals: PostgresCacheSignals::new(pool),
                observed,
            });
        }
    }
    app = app.merge(home);

    let listener = tokio::net::TcpListener::bind(listen).await?;
    let stopping = termination();
    println!("vauban serve listening on {}", listener.local_addr()?);

    let (stop_flushing, flushing_stopped) = tokio::sync::watch::channel(false);
    if let Some(database_url) = announcing_database {
        let mut stopped = flushing_stopped.clone();
        tokio::spawn(async move {
            announcements
                .listen_until(&database_url, async {
                    let _ = stopped.wait_for(|is_stopped| *is_stopped).await;
                })
                .await;
        });
    }
    let flusher = logs.map(|logs| tokio::spawn(logs.keep_flushing(counted, flushing_stopped)));
    let stall_limit = Duration::from_secs(stalled_connection_seconds);
    let app = admitting(vauban_api::assembled(app), HANDLED_AT_ONCE);
    let app = asking_npm_documents_in_turn(app, HANDLED_AT_ONCE / 2);
    let app = vauban_api::counting_answers(app, answers);
    let app = saying_when_to_retry(app);
    serve_until(listener, app, stall_limit, stopping).await;
    let _ = stop_flushing.send(true);
    if let Some(flusher) = flusher {
        let _ = flusher.await;
    }

    Ok(())
}

/// Where what this process counts of its pulls is written.
struct PullLogs {
    pulls: PostgresPullLog,
    unevaluated: PostgresUnevaluatedPulls,
    unavailable: PostgresUnavailablePulls,
    cache_signals: PostgresCacheSignals,
    observed: ObservedCache,
}

impl PullLogs {
    async fn keep_flushing(self, counted: CountedPulls, stopped: watch::Receiver<bool>) {
        let replica = uuid::Uuid::now_v7();
        let cache_signals = HourlyCacheSignals::default();
        let stopped = move || {
            let mut stopped = stopped.clone();
            async move {
                let _ = stopped.wait_for(|is_stopped| *is_stopped).await;
            }
        };
        tokio::join!(
            keep_flushing(&counted.held, &self.pulls, PULL_FLUSH_PERIOD, stopped()),
            keep_flushing_hourly_pulls(
                &counted.unevaluated,
                &self.unevaluated,
                replica,
                PULL_FLUSH_PERIOD,
                stopped(),
            ),
            keep_flushing_hourly_pulls(
                &counted.unavailable,
                &self.unavailable,
                replica,
                PULL_FLUSH_PERIOD,
                stopped(),
            ),
            keep_flushing_cache_signals(
                &cache_signals,
                || (self.observed)(),
                &self.cache_signals,
                replica,
                PULL_FLUSH_PERIOD,
                stopped(),
            ),
        );
    }
}

/// The screens' APIs, and the API's home, which names only what this install offers.
async fn screens(
    pool: &PgPool,
    reads: PgPool,
    registry: &RegistrySettings,
    identity: IdentitySettings,
    feeds_stale_after: Duration,
) -> Result<(Router, Router), Box<dyn std::error::Error>> {
    let bearers = bearers(pool, registry.token_signing_keys.as_deref())?;
    let lifetime = identity.lifetime.lifetime();
    let sign_in = SignIn::prepared(pool, identity).await?;
    let Some(audit_url) = registry.audit_database_url.as_deref() else {
        println!(
            "vauban serve: tokens, invitations, sign-up, second factors, their policy and their \
             reset, and the identity provider are off until VAUBAN_AUDIT_DATABASE_URL is set"
        );
        return Ok((
            identity::screens::unaudited(pool, &sign_in),
            vauban_api::home_router(ApiHome::default()),
        ));
    };
    let audit = PgPoolOptions::new()
        .max_connections(connections::SCREENS_AUDIT)
        .connect(audit_url)
        .await?;
    let audit_reads = PgPoolOptions::new().max_connections(connections::SCREENS_AUDIT_READS);
    let audit_reads = stopping_reads_after(READ_LIMIT, audit_reads)
        .connect(audit_url)
        .await?;
    let screens = Screens {
        pool: pool.clone(),
        reads,
        manifests: registry.durable.manifests(),
        lifetime,
        audit: PostgresAudit::new(audit),
        audit_records: PostgresAuditRecords::new(audit_reads),
    };
    let routes = identity::screens::screens(&screens, &sign_in)
        .await?
        .merge(install(
            &screens,
            identity::screens::registry_host(sign_in.public_url())?,
            feeds_stale_after,
        ))
        .merge(storage::screens(&screens))
        .merge(registry::screens::screens(&screens))
        .merge(composition::screens(&screens))
        .merge(provenance::screens(&screens))
        .merge(intel::screens(&screens))
        .merge(policy::screens::screens(&screens, bearers));
    let offered = vauban_api::offering_home_router(
        home::offered(),
        screens.caller(),
        AuthorisedAdministration::new(screens.authorisation()),
    );
    Ok((routes, offered))
}

/// What the screens say of the install as a whole.
fn install(
    screens: &Screens,
    registry_host: Option<RegistryHost>,
    feeds_stale_after: Duration,
) -> Router {
    let administration = || AuthorisedAdministration::new(screens.authorisation());
    let overview = || {
        overview::InstallOverview::new(
            screens.reads.clone(),
            screens.audit_records.clone(),
            outbox_subscribers(),
            feeds_stale_after,
        )
    };
    vauban_api::frame_router(
        frame::InstallFrame::new(screens.reads.clone()),
        screens.caller(),
        administration(),
    )
    .merge(vauban_api::getting_started_router(
        frame::InstallFrame::new(screens.reads.clone()),
        overview(),
        registry_host.map(|host| host.to_string()),
        screens.caller(),
        administration(),
    ))
    .merge(vauban_api::overview_router(
        overview(),
        screens.caller(),
        administration(),
    ))
}
