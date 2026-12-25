//! The registry: its settings, what it reacts to, and the wiring of its protocols and screens.

use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;
use vauban_composition::infrastructure::PostgresCompositionRecords;
use vauban_identity::infrastructure::audit::PostgresAudit;
use vauban_intel::infrastructure::postgres::{PostgresAdvisorySets, PostgresFindings};
use vauban_outbox::Worker;
use vauban_policy::application::PULLS_WAITING_AT_ONCE;
use vauban_policy::application::{PageVerdicts, UnjudgedAskedFor};
use vauban_policy::infrastructure::postgres::{
    PostgresPolicies, PostgresVerdictCache, PostgresVerdictRequests, PostgresWaivers,
};
use vauban_policy_contract::VerdictStates;
use vauban_provenance::infrastructure::PostgresProvenance;
use vauban_registry::application::{PackagePullThrough, TagRefreshes, UpstreamTagRefresh};
use vauban_registry::contract::{ATTACHMENTS_WANTED, UPSTREAM_PACKUMENT_STALE, UPSTREAM_TAG_STALE};
use vauban_registry::infrastructure::StoredJsonDocuments;
use vauban_registry::infrastructure::attachments_wanted_events::AttachmentsWantedHandler;
use vauban_registry::infrastructure::audit_trail::AuditedTrail;
use vauban_registry::infrastructure::http::{RemoteFetches, UpstreamDownloads};
use vauban_registry::infrastructure::npm_upstream::HttpPackageUpstream;
use vauban_registry::infrastructure::postgres::{
    PostgresManifests, PostgresPackageVersions, PostgresPlacements, PostgresRepositories,
    PostgresUpstreamPackuments,
};
use vauban_registry::infrastructure::upstream::HttpUpstream;
use vauban_registry::infrastructure::upstream_packument_events::UpstreamPackumentStaleHandler;
use vauban_registry::infrastructure::upstream_tag_events::UpstreamTagStaleHandler;

use crate::contexts::authorising;
use crate::contexts::storage::{DurableSettings, DurableStore};

pub mod declaration;
mod declared_tokens;
pub mod directory;
pub mod protocols;
pub mod screens;
pub mod upkeep;

const REGISTRY: &str = "registry";

/// How the upstreams of remote OCI repositories are pulled from.
#[derive(clap::Args)]
pub struct OciUpstreamSettings {
    /// A Docker `config.json` with the credentials remote repositories sign in to upstreams with.
    #[arg(long, env = "VAUBAN_UPSTREAM_CREDENTIALS")]
    upstream_credentials: Option<PathBuf>,
    /// Seconds a remote OCI repository trusts where a tag points before a worker asks its upstream
    /// again; `0` never asks.
    #[arg(long, env = "VAUBAN_OCI_TAG_REFRESH_SECONDS", default_value_t = 600)]
    oci_tag_refresh_seconds: u64,
}

impl OciUpstreamSettings {
    pub fn upstream(&self) -> Result<HttpUpstream, Box<dyn std::error::Error>> {
        Ok(match &self.upstream_credentials {
            Some(path) => HttpUpstream::with_docker_config(&std::fs::read_to_string(path)?)?,
            None => HttpUpstream::new(),
        })
    }

    /// How long a remote's tag is trusted before its upstream is asked again; never when none.
    pub fn tag_refresh(&self) -> Option<Duration> {
        match self.oci_tag_refresh_seconds {
            0 => None,
            seconds => Some(Duration::from_secs(seconds)),
        }
    }
}

/// How remote npm repositories read their upstreams: `serve` on a first read, `work` again once
/// stale.
#[derive(clap::Args)]
pub struct NpmUpstreamSettings {
    /// An `.npmrc` with the tokens remote npm repositories send their upstreams.
    #[arg(long, env = "VAUBAN_NPM_UPSTREAM_CREDENTIALS")]
    npm_upstream_credentials: Option<PathBuf>,
    /// Seconds a remote npm repository answers from a package's kept upstream document before a
    /// worker reads it again.
    #[arg(
        long,
        env = "VAUBAN_NPM_PACKUMENT_REFRESH_SECONDS",
        default_value_t = 600
    )]
    npm_packument_refresh_seconds: u64,
}

impl NpmUpstreamSettings {
    pub fn pull_through(
        &self,
        pool: &PgPool,
    ) -> Result<PackagePullThrough<HttpPackageUpstream, PostgresUpstreamPackuments>, std::io::Error>
    {
        let upstream = match &self.npm_upstream_credentials {
            Some(path) => HttpPackageUpstream::with_npmrc(&std::fs::read_to_string(path)?),
            None => HttpPackageUpstream::new(),
        };
        Ok(PackagePullThrough {
            upstream,
            packuments: PostgresUpstreamPackuments::new(pool.clone()),
            refresh_after: Duration::from_secs(self.npm_packument_refresh_seconds),
        })
    }
}

/// The OCI registry at `/v2`, off unless enabled: every request is decided as the principal its
/// bearer token names, and `/v2/token` issues those tokens.
#[derive(clap::Args)]
pub struct RegistrySettings {
    #[arg(long, env = "VAUBAN_OCI_ENABLED")]
    pub oci_enabled: bool,
    #[command(flatten)]
    pub durable: DurableSettings,
    /// The audit record, connected as the role that can only insert and read it.
    #[arg(long, env = "VAUBAN_AUDIT_DATABASE_URL", hide_env_values = true)]
    pub audit_database_url: Option<String>,
    /// The OCI repositories to declare, comma-separated: `name` for a local one,
    /// `name=registry[/path]` for a remote one, `name=[member+member]` for a virtual one; each
    /// may end in `;rule`s: `anonymous-read`, `immutable`, `enforce`, `enforce=off`,
    /// `keep-days=N`, `keep-last=N`, `quota=SIZE` (bytes, or KiB, MiB, GiB, TiB), and in grants:
    /// `read=`, `write=`, `promote=`, `waive=`, `set-policy=` or `administer=`, each naming
    /// principals joined by `+`.
    #[arg(long, env = "VAUBAN_REPOSITORIES", value_delimiter = ',')]
    pub repositories: Vec<String>,
    /// A JSON file of who may do what on the repositories declared, by repository name, and on the
    /// install: `{"install": {"administer": [...], "set-policy": [...]}, "repositories": {"name":
    /// {"read": [...], "write": [...], "promote": [...], "waive": [...], "set-policy": [...]}}}`. A
    /// repository whose line grants rights is given none here.
    #[arg(long, env = "VAUBAN_ACCESS_FILE")]
    pub access_file: Option<std::path::PathBuf>,
    /// Where the Secrets service accounts take their tokens from are mounted: a folder for each,
    /// named as the Secret and holding its `.dockerconfigjson`.
    #[arg(long, env = "VAUBAN_PULL_SECRETS")]
    pub pull_secrets: Option<std::path::PathBuf>,
    /// The keys bearer tokens are signed with, as `id=base64`, comma-separated: the first signs,
    /// every one verifies, so a key is rotated by listing a new one first.
    #[arg(long, env = "VAUBAN_TOKEN_SIGNING_KEYS", hide_env_values = true)]
    pub token_signing_keys: Option<String>,
    #[command(flatten)]
    pub oci_upstream: OciUpstreamSettings,
    /// How many layers this process downloads at once from one upstream registry; each other one may
    /// add a download.
    #[arg(long, env = "VAUBAN_UPSTREAM_DOWNLOADS", default_value = "8")]
    pub upstream_downloads: NonZeroUsize,
    #[command(flatten)]
    pub npm_upstream: NpmUpstreamSettings,
    /// Bytes of memory the read cache keeps small entries in; zero runs without the tier.
    #[arg(long, env = "VAUBAN_CACHE_MEMORY_SIZE", default_value_t = 0)]
    pub cache_memory_size: u64,
    /// Bytes of disk the read cache claims at startup; zero runs without the tier.
    #[arg(long, env = "VAUBAN_CACHE_DISK_SIZE", default_value_t = 0)]
    pub cache_disk_size: u64,
    #[arg(
        long,
        env = "VAUBAN_CACHE_DIRECTORY",
        default_value = "/var/cache/vauban"
    )]
    pub cache_directory: PathBuf,
    /// Milliseconds a pull with no verdict waits for it to be judged before it is refused as
    /// being evaluated.
    #[arg(long, env = "VAUBAN_PULL_JUDGING_TIMEOUT_MS", default_value_t = 300)]
    pub pull_judging_timeout_ms: u64,
    /// Seconds a pull whose artefact is still being evaluated is held, at most, before it is
    /// refused as being evaluated.
    #[arg(
        long,
        env = "VAUBAN_PULL_EVALUATION_TIMEOUT_SECONDS",
        default_value_t = 20
    )]
    pub pull_evaluation_timeout_seconds: u64,
    /// Pulls held at once until their artefact is evaluated; one more is refused at once.
    #[arg(long, env = "VAUBAN_PULLS_WAITING_AT_ONCE", default_value_t = PULLS_WAITING_AT_ONCE)]
    pub pulls_waiting_at_once: usize,
}

/// A setting the registry cannot run without.
pub fn required(value: Option<String>, name: &str) -> Result<String, String> {
    value.ok_or_else(|| format!("{name} must be set when VAUBAN_OCI_ENABLED is"))
}

pub const SUBSCRIPTION: (&str, &[&str]) = (
    REGISTRY,
    &[
        ATTACHMENTS_WANTED,
        UPSTREAM_PACKUMENT_STALE,
        UPSTREAM_TAG_STALE,
    ],
);

/// How many signatures, attestations and SBOMs `work` downloads at once.
const ATTACHMENTS_DOWNLOADED_AT_ONCE: usize = 2;

/// How many layers `work` downloads at once for the images remote tags move onto.
const TAGGED_DOWNLOADED_AT_ONCE: usize = 2;

pub fn subscribed(
    worker: Worker,
    pool: &PgPool,
    custody: Arc<DurableStore>,
    audit: PostgresAudit,
    tag_refreshes: Arc<TagRefreshes>,
    oci_upstream: &OciUpstreamSettings,
    npm_upstream: &NpmUpstreamSettings,
) -> Result<Worker, Box<dyn std::error::Error>> {
    let worker = worker
        .subscribe(
            ATTACHMENTS_WANTED,
            REGISTRY,
            AttachmentsWantedHandler(RemoteFetches::new(
                PostgresRepositories::new(pool.clone()),
                PostgresManifests::new(pool.clone()),
                custody.clone(),
                UpstreamDownloads::new(oci_upstream.upstream()?, ATTACHMENTS_DOWNLOADED_AT_ONCE),
            )),
        )
        .subscribe(
            UPSTREAM_PACKUMENT_STALE,
            REGISTRY,
            UpstreamPackumentStaleHandler::new(
                PostgresRepositories::new(pool.clone()),
                PostgresPackageVersions::new(pool.clone()),
                npm_upstream.pull_through(pool)?,
            ),
        );
    Ok(worker.subscribe(
        UPSTREAM_TAG_STALE,
        REGISTRY,
        UpstreamTagStaleHandler::new(
            PostgresRepositories::new(pool.clone()),
            PostgresManifests::new(pool.clone()),
            AuditedTrail::new(authorising(pool), audit),
            UpstreamTagRefresh {
                upstream: oci_upstream.upstream()?,
                interval: oci_upstream.tag_refresh(),
                fetches: RemoteFetches::new(
                    PostgresRepositories::new(pool.clone()),
                    PostgresManifests::new(pool.clone()),
                    custody.clone(),
                    UpstreamDownloads::new(oci_upstream.upstream()?, TAGGED_DOWNLOADED_AT_ONCE),
                ),
                verdicts: kept_verdicts(pool),
                documents: StoredJsonDocuments(custody),
                refreshes: tag_refreshes,
            },
        ),
    ))
}

/// The verdicts kept for what a remote holds, a judgement asked for where none is yet.
fn kept_verdicts(pool: &PgPool) -> impl VerdictStates + use<> {
    UnjudgedAskedFor {
        states: PageVerdicts::new(
            PostgresCompositionRecords::new(pool.clone()),
            PostgresFindings::new(pool.clone()),
            PostgresProvenance::new(pool.clone()),
            PostgresPlacements::new(pool.clone()),
            PostgresAdvisorySets::new(pool.clone()),
            PostgresPolicies::new(pool.clone()),
            PostgresWaivers::new(pool.clone()),
            PostgresVerdictCache::new(pool.clone()),
        ),
        requests: PostgresVerdictRequests::new(pool.clone()),
    }
}
