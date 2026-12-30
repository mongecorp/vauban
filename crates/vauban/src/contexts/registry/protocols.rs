//! The registry protocols, OCI's, npm's, Maven's and Cargo's, over one store, one cache and one pull gate.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use vauban_api::CountedRepository;
use vauban_ecosystem::infrastructure::http::{cargo, maven, npm};
use vauban_identity::domain::SessionLifetime;
use vauban_identity::infrastructure::audit::PostgresAudit;
use vauban_identity::infrastructure::decision_cache::DEFAULT_LIFETIME;
use vauban_identity::infrastructure::http as session;
use vauban_identity::infrastructure::http::{RegistryTokenApi, SessionCaller, TrustedProxies};
use vauban_identity::infrastructure::postgres::{
    PostgresAuditNames, PostgresSessions, PostgresSignInThrottle, PostgresTokens,
};
use vauban_identity::infrastructure::registry_token::{
    SecretBearerIdentity, SigningKeys, TokenIdentity,
};
use vauban_identity_contract::{Authorisation, Identity, Reach};
use vauban_memory_budget::MemoryBudget;
use vauban_outbox::Announcements;
use vauban_policy::application::{
    AttachmentsBeside, HourlyPulls, NamedRefusals, PullEnforcement, PullLimits,
};
use vauban_policy::infrastructure::AnnouncedProgress;
use vauban_policy::infrastructure::postgres::PostgresVerdictCache;
use vauban_public_origin::PublicOrigin;
use vauban_registry::application::port::{FollowedTags, Repositories, RepositoryReading};
use vauban_registry::application::{
    FetchedImages, ListedImages, OncePerReader, PulledManifests, TagRefreshes, UpstreamTags,
};
use vauban_registry::domain::declarations;
use vauban_registry::infrastructure::audit_trail::AuditedTrail;
use vauban_registry::infrastructure::authorised_reading::AuthorisedReading;
use vauban_registry::infrastructure::followed_tags::JoinedTags;
use vauban_registry::infrastructure::http as oci;
use vauban_registry::infrastructure::http::{Oci, Promotions, RemoteFetches, UpstreamDownloads};
use vauban_registry::infrastructure::postgres::{
    PostgresManifests, PostgresRefusalsMet, PostgresRepositories,
};
use vauban_registry::infrastructure::repository_access::AuthorisedAccess;
use vauban_registry::infrastructure::upstream::HttpUpstream;
use vauban_storage::application::CacheSignals;
use vauban_storage::infrastructure::budgeted::Budgeted;
use vauban_storage::infrastructure::custody::Custody;
use vauban_storage::infrastructure::read_cache::{ReadCache, ReadCacheSettings};

use crate::connections;
use crate::contexts::ecosystem;
use crate::contexts::identity::signing_keys;
use crate::contexts::policy::{
    Judging, VerdictKeys, artefact_judging, read_attachments, verdict_keys,
};
use crate::contexts::registry::declaration::{access_in, apply_repository_declaration};
use crate::contexts::registry::{RegistrySettings, required};
use crate::contexts::storage::{DurableStore, InstalledManifests};
use crate::contexts::{Authorising, authorising};
use crate::dependency_checks::DependencyChecks;

/// How long a promotion waits for the images its source does not hold: less than any client or
/// proxy waits for an answer.
const PROMOTION_PATIENCE: Duration = Duration::from_secs(20);

/// The read cache in front of the durable store.
type CachedStore = Arc<ReadCache<Budgeted<DurableStore>>>;

/// The gate every pull passes, whichever protocol asks.
type PullGate =
    Arc<PullEnforcement<VerdictKeys, PostgresVerdictCache, Arc<Judging>, AnnouncedProgress>>;

/// What the protocols share: who asks, what they may do, and where the bytes are.
pub struct Protocols {
    pub pool: PgPool,
    pub audit: PostgresAudit,
    pub keys: SigningKeys,
    pub cache: CachedStore,
    pub enforcement: PullGate,
    pub upstream: HttpUpstream,
}

impl Protocols {
    pub fn trail(
        &self,
    ) -> OncePerReader<AuditedTrail<Authorising, PostgresAudit>, PostgresRefusalsMet> {
        OncePerReader::new(
            AuditedTrail::new(authorising(&self.pool), self.audit.clone()),
            PostgresRefusalsMet::new(self.pool.clone()),
        )
    }

    pub fn tokens(&self) -> TokenIdentity<PostgresTokens> {
        TokenIdentity::new(
            PostgresTokens::new(self.pool.clone()),
            self.keys.clone(),
            DEFAULT_LIFETIME,
        )
    }

    pub fn access(&self) -> AuthorisedAccess<TokenIdentity<PostgresTokens>, Authorising> {
        AuthorisedAccess::new(self.tokens(), authorising(&self.pool))
    }

    /// Who asks, by a bearer token or by a personal token sent as one.
    pub fn bearers(&self) -> SecretBearerIdentity<TokenIdentity<PostgresTokens>, PostgresTokens> {
        SecretBearerIdentity::new(
            self.tokens(),
            PostgresTokens::new(self.pool.clone()),
            DEFAULT_LIFETIME,
        )
    }
}

/// What `serve` counts of the pulls it answers, written to the database now and then.
#[derive(Clone, Default)]
pub struct CountedPulls {
    pub held: Arc<PulledManifests>,
    pub unevaluated: Arc<HourlyPulls>,
    pub unavailable: Arc<HourlyPulls>,
}

pub async fn protocols(
    settings: RegistrySettings,
    proxies: TrustedProxies,
    public_url: Option<String>,
    counted: CountedPulls,
    announcements: Arc<Announcements>,
    lifetime: SessionLifetime,
    answers: Arc<vauban_api::Answers>,
) -> Result<(Router, ObservedCache), Box<dyn std::error::Error>> {
    let tag_refresh = settings.tag_refresh();
    let pool = settings.durable.pool_of(connections::PROTOCOLS).await?;
    let manifests = settings.durable.manifests();
    let names = declarations(&settings.repositories).map_err(|error| error.to_string())?;
    let access = access_in(settings.access_file.as_deref())?;
    let audit_url = required(settings.audit_database_url, "VAUBAN_AUDIT_DATABASE_URL")?;
    let audit = PostgresAudit::new(
        PgPoolOptions::new()
            .max_connections(connections::PROTOCOLS_AUDIT)
            .connect(&audit_url)
            .await?,
    );
    let secrets = settings.pull_secrets.as_deref();
    let not_taken = apply_repository_declaration(&pool, &audit, &names, &access, secrets).await?;
    for refusal in not_taken {
        eprintln!("vauban: {refusal}");
    }
    let listed = required(settings.token_signing_keys, "VAUBAN_TOKEN_SIGNING_KEYS")?;
    let keys = signing_keys(&listed)?;
    let origin = PublicOrigin::new(public_url.as_deref(), proxies.clone());
    let token_endpoint = session::registry_token_router(RegistryTokenApi::new(
        PostgresTokens::new(pool.clone()),
        PostgresSignInThrottle::new(pool.clone()),
        keys.clone(),
        proxies.clone(),
    ));
    let store_requests = settings.durable.store.requests.clone();
    let checks = DependencyChecks::default();
    let checked_store = settings.durable.store.clone().store()?;
    tokio::spawn(checks.clone().keep_checking(pool.clone(), checked_store));
    let store = settings.durable.store()?;
    let memory = MemoryBudget::of_this_container();
    let cache = Arc::new(
        ReadCache::open(
            Budgeted::new(Custody::new(store, pool.clone()), memory.clone()),
            ReadCacheSettings {
                directory: settings.cache_directory,
                memory_size: settings.cache_memory_size,
                disk_size: settings.cache_disk_size,
            },
        )
        .await?,
    );
    let upstream = settings.oci_upstream.upstream()?;
    let downloads = UpstreamDownloads::new(upstream.clone(), settings.upstream_downloads.get());
    let enforcement = Arc::new(
        PullEnforcement::new(
            verdict_keys(&pool),
            PostgresVerdictCache::new(pool.clone()),
            Arc::new(artefact_judging(pool.clone(), manifests.clone())),
            AnnouncedProgress(announcements),
            PullLimits {
                judging: Duration::from_millis(settings.pull_judging_timeout_ms),
                evaluation: Duration::from_secs(settings.pull_evaluation_timeout_seconds),
            },
        )
        .waiting_at_most(settings.pulls_waiting_at_once)
        .counting_hours_in(counted.unevaluated, counted.unavailable),
    );
    let shared = Protocols {
        pool,
        audit,
        keys,
        cache,
        enforcement,
        upstream,
    };
    let bearers = shared.bearers();
    let cargo = ecosystem::cargo_protocol(&shared, memory.clone(), origin.clone());
    let maven = ecosystem::maven_protocol(&shared, proxies, origin.clone());
    let npm = ecosystem::npm_protocol(
        &shared,
        &settings.npm_upstream,
        downloads.places(),
        memory.clone(),
        origin.clone(),
    )?;
    let tag_downloads = downloads.clone();
    let tag_refreshes = Arc::new(TagRefreshes::default());
    let promotions = promotions(&shared, manifests.clone(), downloads.clone(), lifetime);
    let oci = Oci::new(
        PostgresRepositories::new(shared.pool.clone()),
        PostgresManifests::new(shared.pool.clone()),
        shared.cache.clone(),
        downloads,
        shared.trail(),
        shared.access(),
    )
    .recording_pulls_in(counted.held)
    .within(memory.clone())
    .reached_through(origin);
    let oci = match tag_refresh {
        Some(interval) => oci.following_tags_with(followed_tags(
            &shared,
            manifests.clone(),
            tag_downloads,
            interval,
            tag_refreshes.clone(),
        )),
        None => oci,
    };
    let oci = match public_url {
        Some(public_url) => oci.addressing_denials_at(&public_url),
        None => oci,
    };
    let (observed, judged) = (shared.cache.clone(), shared.enforcement.clone());
    let unavailable = shared.enforcement.unavailable();
    let attachments = read_attachments(&shared.pool, manifests.clone());
    let enforcement = AttachmentsBeside::new(attachments, shared.enforcement, unavailable);
    let metrics_reader = Arc::new(MetricsReader {
        identity: bearers,
        repositories: PostgresRepositories::new(shared.pool.clone()),
        reading: AuthorisedReading::new(authorising(&shared.pool)),
    });
    let counted_answers = answers.clone();
    let router = vauban_api::protocols(vec![
        vauban_api::ProtocolRoutes {
            prefix: oci::PREFIX,
            router: oci::router(oci.enforcing(enforcement)),
        },
        vauban_api::ProtocolRoutes {
            prefix: npm::PREFIX,
            router: npm,
        },
        vauban_api::ProtocolRoutes {
            prefix: maven::PREFIX,
            router: maven,
        },
        vauban_api::ProtocolRoutes {
            prefix: cargo::PREFIX,
            router: cargo,
        },
    ])?
    .merge(token_endpoint)
    .merge(promotions)
    .merge(vauban_api::metrics_by_reader(
        move || {
            [
                observed.statistics().samples(),
                judged.samples(),
                counted_answers.samples(),
                tag_refreshes.samples(),
                checks.samples(),
                memory.samples(),
                store_requests.samples(),
            ]
            .concat()
        },
        move |bearer| {
            let (reader, answers) = (metrics_reader.clone(), answers.clone());
            async move { answers.samples_of(&reader.readable_by(&bearer).await) }
        },
    ));
    Ok((router, signals_of(shared.cache)))
}

/// How long a scrape waits to learn which repositories its bearer may read, less than Prometheus
/// waits for the scrape.
const NAMING_PATIENCE: Duration = Duration::from_secs(2);

/// Who scrapes `/metrics`, and the repositories it may be told the names of.
struct MetricsReader<I, Z> {
    identity: I,
    repositories: PostgresRepositories,
    reading: AuthorisedReading<Z>,
}

impl<I: Identity, Z: Authorisation + Reach> MetricsReader<I, Z> {
    /// The repositories `bearer` may read, by name: none when it names nobody, or when nobody can
    /// tell, so what names none is scraped all the same.
    async fn readable_by(&self, bearer: &str) -> Vec<CountedRepository> {
        match tokio::time::timeout(NAMING_PATIENCE, self.named(bearer)).await {
            Ok(Ok(named)) => named,
            Ok(Err(error)) => {
                tracing::warn!(%error, "the metrics name no repository: who may read them is unknown");
                Vec::new()
            }
            Err(_) => {
                tracing::warn!("the metrics name no repository: who may read them took too long");
                Vec::new()
            }
        }
    }

    async fn named(
        &self,
        bearer: &str,
    ) -> Result<Vec<CountedRepository>, Box<dyn std::error::Error>> {
        let Some(caller) = self.identity.resolve(bearer).await? else {
            return Ok(Vec::new());
        };
        let readable = RepositoryReading::readable(&self.reading, &caller).await?;
        let listed = self.repositories.listed().await?;
        let named = listed
            .iter()
            .filter(|repository| readable.contains(&repository.id()));
        Ok(named
            .map(|repository| CountedRepository {
                protocol: repository.ecosystem().as_str(),
                name: repository.name().to_string(),
            })
            .collect())
    }
}

/// The tags of remotes, followed with what `serve` already pulls through with.
fn followed_tags(
    shared: &Protocols,
    documents: InstalledManifests,
    downloads: UpstreamDownloads,
    interval: Duration,
    refreshes: Arc<TagRefreshes>,
) -> Arc<dyn FollowedTags> {
    let pool = &shared.pool;
    Arc::new(JoinedTags::new(UpstreamTags {
        repositories: PostgresRepositories::new(pool.clone()),
        manifests: PostgresManifests::new(pool.clone()),
        trail: shared.trail(),
        upstream: shared.upstream.clone(),
        interval,
        fetches: RemoteFetches::new(
            PostgresRepositories::new(pool.clone()),
            PostgresManifests::new(pool.clone()),
            shared.cache.clone(),
            downloads,
        ),
        documents,
        refreshes,
    }))
}

fn promotions(
    shared: &Protocols,
    documents: InstalledManifests,
    downloads: UpstreamDownloads,
    lifetime: SessionLifetime,
) -> Router {
    let pool = &shared.pool;
    oci::promotions_router(
        Promotions {
            repositories: PostgresRepositories::new(pool.clone()),
            manifests: PostgresManifests::new(pool.clone()),
            documents: documents.clone(),
            images: FetchedImages {
                listed: ListedImages {
                    manifests: PostgresManifests::new(pool.clone()),
                    documents: documents.clone(),
                },
                missing: RemoteFetches::new(
                    PostgresRepositories::new(pool.clone()),
                    PostgresManifests::new(pool.clone()),
                    shared.cache.clone(),
                    downloads,
                ),
                patience: PROMOTION_PATIENCE,
            },
            trail: shared.trail(),
            access: shared.access(),
            gate: NamedRefusals::new(
                artefact_judging(pool.clone(), documents),
                PostgresAuditNames::new(pool.clone()),
            ),
        },
        SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
    )
}

/// The read cache's running signals, as it reports them now.
pub type ObservedCache = Arc<dyn Fn() -> CacheSignals + Send + Sync>;

fn signals_of(cache: CachedStore) -> ObservedCache {
    Arc::new(move || {
        let statistics = cache.statistics();
        CacheSignals {
            hits: statistics.hits,
            evictions: statistics.evictions,
            bypasses: statistics.bypasses,
        }
    })
}
