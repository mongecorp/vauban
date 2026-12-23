use std::net::SocketAddr;
use std::num::{NonZeroU64, NonZeroUsize};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use clap::Parser;
use maven_repositories::RegistryMavenRepositories;
use npm_repositories::{RegistryNpmPackages, RegistryNpmRepositories};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use stalled_connections::{DEFAULT_STALL_LIMIT, serve_until};
use time::OffsetDateTime;
use tokio::signal::unix::{SignalKind, signal};
use vauban_api::{ApiHome, AuthorisedAdministration};
use vauban_composition::application::port::{ImageManifests, ManifestError, SuppliedDocument};
use vauban_composition::contract::{
    COMPONENTS_EXTRACTED, COMPOSITION_RECORDED, COMPOSITION_UNDETERMINED,
};
use vauban_composition::domain::{Composer, Extractor, SbomAttachment, TraversalLimits};
use vauban_composition::infrastructure::http::{self as composition_http, LineageApi};
use vauban_composition::infrastructure::{
    ArtefactHeldAsHandler, ArtefactIngestedHandler, AuthorisedReading, COMPOSITION,
    CompositionRecordedHandler, MavenSbomSuppliedHandler, PostgresCompositionRecords,
    PostgresLineage, StoredAwaitedCompositions, StoredImageManifests, StoredLayerTraversal,
    TemporaryRpmSqlite,
};
use vauban_ecosystem::contract::Ecosystem;
use vauban_ecosystem::infrastructure::feed_advisories::FeedAdvisories;
use vauban_ecosystem::infrastructure::http::maven::{self, Maven};
use vauban_ecosystem::infrastructure::http::npm::{self, Npm};
use vauban_identity::application::{
    DeclaredMember, DeclaredRepository, Holder, IdentityStoreError, LocalAuthorisation,
    RepositoryDirectory, appoint_install_administrator, bootstrap_principal,
    close_ended_passkey_ceremonies, close_ended_pending_sessions, close_ended_provider_sign_ins,
    close_ended_sessions, declare_repository_grants, forget_expired_invitations,
    forget_expired_reset_links, forget_expired_sign_up_requests, forget_quiet_attempts,
    require_second_factors_from_install, reseal_totp_factors,
};
use vauban_identity::domain::{
    ClientEcosystem, PasskeyRelyingParty, Password, PrincipalName, RegistryHost, RepositoryShape,
    SessionLifetime, TotpKeyring,
};
use vauban_identity::infrastructure::audit::{
    AuditPartitions, PostgresAudit, PostgresAuditRecords,
};
use vauban_identity::infrastructure::breached_passwords::PwnedPasswordsRange;
use vauban_identity::infrastructure::decision_cache::{CachedAuthorisation, DEFAULT_LIFETIME};
use vauban_identity::infrastructure::http::{
    self as session, AuditApi, EnrolmentApi, InvitationsApi, PROVIDER_SIGN_IN_CALLBACK,
    PasskeySignInApi, PasswordResetsApi, PrincipalsApi, ProviderSignInApi, RecoveryApi,
    RegistryTokenApi, SecondFactorPolicyApi, SecondFactorResetApi, SecondFactorsApi, SessionApi,
    SessionCaller, SessionProofApi, SignUpApi, TokensApi, TrustedProxies,
};
use vauban_identity::infrastructure::openid_provider::OpenIdProvider;
use vauban_identity::infrastructure::passwords::Argon2Passwords;
use vauban_identity::infrastructure::postgres::{
    PostgresAuditNames, PostgresGrants, PostgresInvitations, PostgresPasskeyCeremonies,
    PostgresPasskeys, PostgresPasswordResets, PostgresPendingSessions, PostgresPrincipals,
    PostgresProviderPrincipals, PostgresProviderSignIns, PostgresRecoveryCodes,
    PostgresSecondFactorPolicy, PostgresSecondFactorReset, PostgresSessions,
    PostgresSignInThrottle, PostgresSignUps, PostgresTokens, PostgresTotpFactors,
};
use vauban_identity::infrastructure::registry_token::{
    InvalidSigningKeys, SecretBearerIdentity, SigningKeys, TokenBasicCredentials, TokenIdentity,
};
use vauban_identity_contract::{Action, Caller, Identity, IdentityError, Resource};
use vauban_intel::application::port::Exposures;
use vauban_intel::application::{
    ADVISORIES_PER_PAGE, AdvisoriesAffecting, AffectedBy, ArtefactMatching, ExposurePages,
    ExposureRefresh, feed_age, rebuild_findings, rematch_advisories, score_advisories_kept_before,
    sync_advisories,
};
use vauban_intel::contract::{
    EXPOSURE_REBUILD_REQUESTED, FINDINGS_CHANGED, FINDINGS_MATCHED, FINDINGS_REBUILT,
    REPOSITORY_EXPOSURE_PAGE,
};
use vauban_intel::domain::UnlistingLimit;
use vauban_intel::infrastructure::authorised_feeds_access::AuthorisedFeedsAccess;
use vauban_intel::infrastructure::components_extracted::{ComponentsExtractedHandler, INTEL};
use vauban_intel::infrastructure::exposure_events::{
    ExposureRebuildRequestedHandler, FindingsChangedExposureHandler, HoldingsChangedHandler,
    RepositoryExposurePageHandler, RepositoryHoldingsChangedHandler,
};
use vauban_intel::infrastructure::http::{self as intel_http, AdvisoryFeedsApi};
use vauban_intel::infrastructure::mirror::MirrorBundle;
use vauban_intel::infrastructure::osv_download::OsvDownload;
use vauban_intel::infrastructure::postgres::{
    PostgresAdvisoryRanges, PostgresAdvisoryResolution, PostgresAdvisoryScoring,
    PostgresAdvisorySets, PostgresExposurePages, PostgresExposures, PostgresFiledAdvisories,
    PostgresFindings, PostgresFindingsRebuilds, PostgresMatchingTurns,
};
use vauban_outbox::{Announcements, Worker};
use vauban_policy::application::port::{
    HourlyPullLog, PolicyPreviews, ReevaluateReleased, RepositoryNames, RepositoryNamesError,
};
use vauban_policy::application::{
    ArtefactJudging, AttachedStates, AttachmentsBeside, CurrentVerdictKeys, DraftPreview,
    EnforcementPreview, HeldRejudging, HourlyPulls, KeptOrForeseen, LiveWaivers, NamedRefusals,
    NewlyEnforcedJudging, PULLS_WAITING_AT_ONCE, PageVerdicts, PreviewPages, PullEnforcement,
    PullLimits, RebuiltReleasedJudging, ReleasedReevaluation, WaiverLapsing, WhereEnforcedJudging,
    expiring_waivers, judge_expired_again, keep_flushing_hourly_pulls, lapse_waivers,
    remove_superseded_verdicts,
};
use vauban_policy::infrastructure::http::{
    self as policy_http, AdvisorySetChangesApi, DenialsApi, PolicyApi, PolicyPreviewsApi,
    WaiversApi, advisory_set_changes_router, denials_router, policy_previews_router, policy_router,
    waivers_router,
};
use vauban_policy::infrastructure::postgres::{
    PostgresDenials, PostgresEnforcedRepositoryPages, PostgresExpiredVerdicts,
    PostgresKeptRefusals, PostgresPolicies, PostgresPolicyPreviews, PostgresReevaluations,
    PostgresRejudgingPages, PostgresReleasedJudgingPages, PostgresSupersededVerdicts,
    PostgresUnavailablePulls, PostgresUnevaluatedPulls, PostgresUnjudgedArtefacts,
    PostgresVerdictCache, PostgresVersionsInForce, PostgresWaivers,
};
use vauban_policy::infrastructure::{
    AnnouncedProgress, ArtefactsUnjudgedHandler, AuthorisedDenialAccess, AuthorisedWaiverAccess,
    CompositionUndeterminedHandler, EnforcedRepositoryJudgingHandler, EnforcementEnabledHandler,
    FindingsChangedHandler, FindingsMatchedHandler, FindingsRebuiltHandler, LeftToTheDelivery,
    PolicyPreviewPageHandler, ProvenanceChangedHandler, PushedAgainHandler, ReadAttachments,
    ReleasedJudgingHandler, RepositoryTrustChangedHandler, StandingEvidence,
    VerdictInputsChangedHandler, WaiverExpiryReachedHandler,
};
use vauban_policy_contract::{
    ARTEFACTS_UNJUDGED, ENFORCED_REPOSITORY_JUDGING, JUDGING_UPGRADED, POLICY_PREVIEW_PAGE,
    RELEASED_JUDGING, VERDICT_INPUTS_CHANGED, WAIVER_EXPIRY_REACHED,
};
use vauban_preflight::{Gap, REQUIRED_ROLES, Unmet, database_gaps};
use vauban_provenance::application::port::{
    RepositoriesUnavailable, RepositoryAuthorities, RepositoryNames as TrustingRepositoryNames,
};
use vauban_provenance::application::{
    ProvenanceRecording, ProvenancesUnderTrust, StandingsUnderTrust, check_unchecked_with_keys,
    read_attached_before, rewrite_kept_keys, tell_apart_key_bundles,
};
use vauban_provenance::application::{check_provenances_again, check_signatures_again};
use vauban_provenance::contract::{KEY_CHECKS_PAGE, PROVENANCE_CHANGED, REPOSITORY_TRUST_CHANGED};
use vauban_provenance::infrastructure::http::{
    self as provenance_http, ArtefactSignaturesApi, RepositoryTrustApi, artefact_signatures_router,
    repository_trust_router,
};
use vauban_provenance::infrastructure::{
    ArtefactIngestedHandler as ProvenanceRecordingHandler, KeyChecks, KeyChecksPageHandler,
    PROVENANCE, PostgresProvenance, PostgresTrustPolicies, SIGSTORE_PUBLIC_ROOT,
    SigstoreSignatures, StoredAttestations, TrustChangedKeyChecksHandler, TrustRoot,
};
use vauban_public_origin::PublicOrigin;
use vauban_registry::application::ingest_uncomposed_images;
use vauban_registry::application::port::{
    DeclarationTurns, JsonDocumentError, JsonDocuments, ReadThrough, RemovedFetches, Repositories,
    RepositoriesError,
};
use vauban_registry::application::{
    FetchedImages, IndexedImages, ListFacts, ListedImages, PackageDeprecation, PackageDownload,
    PackagePublication, PackagePullThrough, PackageReading, PackageTagging, PromotionPreviews,
    PulledManifests, ReadablePlacements, ReferrerAttachment, apply_retention, declare_repositories,
    expire_idle_uploads, ingest_uncomposed_package_versions, keep_flushing,
    publish_what_versions_are_held_as, retire_undeclared_repositories,
};
use vauban_registry::contract::ATTACHMENTS_WANTED;
use vauban_registry::contract::{
    ARTEFACT_HELD_AS, ARTEFACT_INGESTED, ENFORCEMENT_ENABLED, HOLDINGS_CHANGED,
    MAVEN_SBOM_SUPPLIED, REPOSITORY_HOLDINGS_CHANGED, ReferencedBlobs, UPSTREAM_PACKUMENT_STALE,
};
use vauban_registry::domain::{
    Repository, RepositoryDeclaration, RepositoryId, RepositoryKind, ResolutionOrder, declarations,
};

use maven_repositories::{RegistryMavenDeployments, RegistryMavenDownloads};
use signed_artefacts::SignaturesKept;
use vauban_registry::application::{
    LARGEST_MAVEN_FILE, MavenDeployment, MavenDownload, MavenPullThrough, WITHDRAWAL_WINDOW,
    forget_artifacts_upstreams_lack, ingest_uncomposed_maven_files,
};
use vauban_registry::infrastructure::attachments_wanted_events::AttachmentsWantedHandler;
use vauban_registry::infrastructure::postgres::{PostgresMavenFiles, PostgresRemoteMavenVersions};

use vauban_registry::infrastructure::StoredJsonDocuments;
use vauban_registry::infrastructure::audit_trail::AuditedTrail;
use vauban_registry::infrastructure::authorised_reading::AuthorisedReading as RegistryReading;
use vauban_registry::infrastructure::http::{
    self as oci, Oci, Promotions, RemoteFetches, RepositoriesApi, UpstreamDownloads,
    repositories_openapi, repositories_router,
};
use vauban_registry::infrastructure::npm_upstream::HttpPackageUpstream;
use vauban_registry::infrastructure::postgres::{
    PostgresArtefactHoldings, PostgresDeclarationTurns, PostgresManifests, PostgresPackageVersions,
    PostgresPlacements, PostgresPullLog, PostgresReferencedBlobs, PostgresRepositories,
    PostgresUpstreamPackuments,
};
use vauban_registry::infrastructure::repository_access::AuthorisedAccess;
use vauban_registry::infrastructure::upstream::HttpUpstream;
use vauban_registry::infrastructure::upstream_packument_events::UpstreamPackumentStaleHandler;
use vauban_storage::application::port::{BlobReferences, BlobReferencesError, CacheSignalLog};
use vauban_storage::application::{CacheSignals, HourlyCacheSignals, keep_flushing_cache_signals};
use vauban_storage::contract::Digest;
use vauban_storage::domain::collect_garbage;
use vauban_storage::infrastructure::blob_ledger::PostgresBlobLedger;
use vauban_storage::infrastructure::custody::Custody;
use vauban_storage::infrastructure::http as storage_http;
use vauban_storage::infrastructure::read_cache::{ReadCache, ReadCacheSettings};
use vauban_storage::infrastructure::s3::{S3BlobStore, S3Settings, Unreachable};
use vauban_storage::infrastructure::{
    AuthorisedAdministration as StorageAdministration, PostgresCacheSignals,
};
use vauban_telemetry::Sample;

/// How long a delivery holds its event before another `work` replica may take it.
const DELIVERY_LEASE: Duration = Duration::from_secs(15 * 60);
/// The contexts that subscribe to outbox topics, by name: an event leaves once each has it.
const POLICY: &str = "policy";
const REGISTRY: &str = "registry";

/// Each outbox subscriber `work` delivers to, with its topics, as `Worker::subscribers` lists them:
/// what serve reads the outbox age of.
fn outbox_subscribers() -> Vec<(&'static str, Vec<String>)> {
    vec![
        (
            COMPOSITION,
            vec![
                ARTEFACT_HELD_AS.to_owned(),
                ARTEFACT_INGESTED.to_owned(),
                COMPOSITION_RECORDED.to_owned(),
                MAVEN_SBOM_SUPPLIED.to_owned(),
            ],
        ),
        (
            INTEL,
            vec![
                HOLDINGS_CHANGED.to_owned(),
                COMPONENTS_EXTRACTED.to_owned(),
                EXPOSURE_REBUILD_REQUESTED.to_owned(),
                REPOSITORY_EXPOSURE_PAGE.to_owned(),
                FINDINGS_CHANGED.to_owned(),
                REPOSITORY_HOLDINGS_CHANGED.to_owned(),
            ],
        ),
        (
            POLICY,
            vec![
                HOLDINGS_CHANGED.to_owned(),
                ARTEFACTS_UNJUDGED.to_owned(),
                COMPOSITION_UNDETERMINED.to_owned(),
                ENFORCED_REPOSITORY_JUDGING.to_owned(),
                FINDINGS_CHANGED.to_owned(),
                FINDINGS_MATCHED.to_owned(),
                FINDINGS_REBUILT.to_owned(),
                JUDGING_UPGRADED.to_owned(),
                POLICY_PREVIEW_PAGE.to_owned(),
                PROVENANCE_CHANGED.to_owned(),
                RELEASED_JUDGING.to_owned(),
                ENFORCEMENT_ENABLED.to_owned(),
                REPOSITORY_TRUST_CHANGED.to_owned(),
                VERDICT_INPUTS_CHANGED.to_owned(),
                WAIVER_EXPIRY_REACHED.to_owned(),
            ],
        ),
        (
            PROVENANCE,
            vec![
                ARTEFACT_INGESTED.to_owned(),
                KEY_CHECKS_PAGE.to_owned(),
                REPOSITORY_TRUST_CHANGED.to_owned(),
            ],
        ),
        (
            REGISTRY,
            vec![
                ATTACHMENTS_WANTED.to_owned(),
                UPSTREAM_PACKUMENT_STALE.to_owned(),
            ],
        ),
    ]
}
/// How many signatures, attestations and SBOMs `work` downloads at once.
const ATTACHMENTS_DOWNLOADED_AT_ONCE: usize = 2;
/// How often `work` reads the outbox backlog it exports.
const BACKLOG_PERIOD: Duration = Duration::from_secs(10);
const BACKLOG_UNPOISONED: &str = "no thread panics while holding the backlog";
/// How often serve writes the pulls it held.
const PULL_FLUSH_PERIOD: Duration = Duration::from_secs(60);

/// How often work checks that what each advisory is kept reaching is what the artefacts add up to.
const EXPOSURES_CHECK_PERIOD: Duration = Duration::from_secs(600);

mod database_pool;
mod frame;
mod home;
mod maintain_steps;
mod maven_repositories;
mod migration_runs;
mod migration_timings;
mod npm_repositories;
mod outbound;
mod overview;
mod rebuild_room;
mod signed_artefacts;
mod stalled_connections;

#[derive(clap::Parser)]
#[command(name = "vauban", version)]
enum Cmd {
    /// HTTP: registry protocols and the APIs. N replicas, HPA on network I/O.
    Serve {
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
        #[command(flatten)]
        registry: Box<RegistrySettings>,
        #[command(flatten)]
        identity: IdentitySettings,
    },
    /// Outbox consumer: extraction, verification, matching, finding writes.
    Work {
        #[arg(long, env = "VAUBAN_LISTEN", default_value = "0.0.0.0:8080")]
        listen: SocketAddr,
        #[command(flatten)]
        durable: DurableSettings,
        #[command(flatten)]
        extraction: ExtractionSettings,
        /// The audit record a lapsed waiver is recorded in, as the role that can only insert and
        /// read it.
        #[arg(long, env = "VAUBAN_AUDIT_DATABASE_URL")]
        audit_database_url: String,
        #[command(flatten)]
        oci_upstream: OciUpstreamSettings,
        #[command(flatten)]
        npm_upstream: NpmUpstreamSettings,
        #[command(flatten)]
        signatures: SignatureSettings,
    },
    /// CronJob: feed sync, garbage collection, retention.
    Maintain {
        #[command(flatten)]
        durable: DurableSettings,
        /// How long a blob stays unreferenced before collection may take it.
        #[arg(long, env = "VAUBAN_GC_GRACE_SECONDS", default_value_t = 24 * 60 * 60)]
        gc_grace_seconds: u64,
        #[command(flatten)]
        signatures: SignatureSettings,
        #[command(flatten)]
        audit: AuditSettings,
        #[command(flatten)]
        lifetime: LifetimeSettings,
        #[command(flatten)]
        totp: TotpSettings,
        #[command(flatten)]
        advisories: AdvisorySettings,
        #[command(flatten)]
        storage: DatabaseStorage,
        /// Apply the repository declaration and exit, without the housekeeping: what a deployment
        /// runs once, so serve need not.
        #[arg(long)]
        apply_declaration: bool,
        /// The OCI repositories to declare, as serve's `VAUBAN_REPOSITORIES` reads them.
        #[arg(long, env = "VAUBAN_REPOSITORIES", value_delimiter = ',')]
        repositories: Vec<String>,
    },
    /// Helm hook Job: a preflight naming every unmet prerequisite, then forward-only migrations.
    Migrate {
        /// Connect as the migration role — the only one holding DDL.
        #[arg(long, env = "VAUBAN_MIGRATION_DATABASE_URL")]
        database_url: String,
        #[command(flatten)]
        store: StoreSettings,
        #[command(flatten)]
        storage: DatabaseStorage,
        /// Seconds the run may be kept waiting in all by transactions open on the tables it alters, a
        /// database backup's for instance, before it fails.
        #[arg(long, env = "VAUBAN_MIGRATION_PATIENCE_SECONDS", default_value_t = 40)]
        patience_seconds: u64,
    },
    /// Write the OpenAPI document to stdout.
    DumpOpenapi,
}

/// How remote npm repositories read their upstreams: `serve` on a first read, `work` again once
/// stale.
#[derive(clap::Args)]
struct NpmUpstreamSettings {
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
    fn pull_through(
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

/// How the upstreams of remote OCI repositories are pulled from.
#[derive(clap::Args)]
struct OciUpstreamSettings {
    /// A Docker `config.json` with the credentials remote repositories sign in to upstreams with.
    #[arg(long, env = "VAUBAN_UPSTREAM_CREDENTIALS")]
    upstream_credentials: Option<PathBuf>,
}

impl OciUpstreamSettings {
    fn upstream(&self) -> Result<HttpUpstream, Box<dyn std::error::Error>> {
        Ok(match &self.upstream_credentials {
            Some(path) => HttpUpstream::with_docker_config(&std::fs::read_to_string(path)?)?,
            None => HttpUpstream::new(),
        })
    }
}

/// The OCI registry at `/v2`, off unless enabled: every request is decided as the principal its
/// bearer token names, and `/v2/token` issues those tokens.
#[derive(clap::Args)]
struct RegistrySettings {
    #[arg(long, env = "VAUBAN_OCI_ENABLED")]
    oci_enabled: bool,
    #[command(flatten)]
    durable: DurableSettings,
    /// The audit record, connected as the role that can only insert and read it.
    #[arg(long, env = "VAUBAN_AUDIT_DATABASE_URL")]
    audit_database_url: Option<String>,
    /// The OCI repositories to declare, comma-separated: `name` for a local one,
    /// `name=registry[/path]` for a remote one, `name=[member+member]` for a virtual one; each
    /// may end in `;rule`s: `anonymous-read`, `immutable`, `enforce`, `enforce=off`,
    /// `keep-days=N`, `keep-last=N`, `quota=SIZE` (bytes, or KiB, MiB, GiB, TiB), and in grants:
    /// `read=`, `write=`, `promote=`, `waive=`, `set-policy=` or `administer=`, each naming
    /// principals joined by `+`.
    #[arg(long, env = "VAUBAN_REPOSITORIES", value_delimiter = ',')]
    repositories: Vec<String>,
    /// The keys bearer tokens are signed with, as `id=base64`, comma-separated: the first signs,
    /// every one verifies, so a key is rotated by listing a new one first.
    #[arg(long, env = "VAUBAN_TOKEN_SIGNING_KEYS", hide_env_values = true)]
    token_signing_keys: Option<String>,
    #[command(flatten)]
    oci_upstream: OciUpstreamSettings,
    /// How many layers this process downloads at once from one upstream registry; each other one may
    /// add a download.
    #[arg(long, env = "VAUBAN_UPSTREAM_DOWNLOADS", default_value = "8")]
    upstream_downloads: NonZeroUsize,
    #[command(flatten)]
    npm_upstream: NpmUpstreamSettings,
    /// Bytes of memory the read cache keeps small entries in; zero runs without the tier.
    #[arg(long, env = "VAUBAN_CACHE_MEMORY_SIZE", default_value_t = 0)]
    cache_memory_size: u64,
    /// Bytes of disk the read cache claims at startup; zero runs without the tier.
    #[arg(long, env = "VAUBAN_CACHE_DISK_SIZE", default_value_t = 0)]
    cache_disk_size: u64,
    #[arg(
        long,
        env = "VAUBAN_CACHE_DIRECTORY",
        default_value = "/var/cache/vauban"
    )]
    cache_directory: PathBuf,
    /// Milliseconds a pull with no verdict waits for it to be judged before it is refused as
    /// being evaluated.
    #[arg(long, env = "VAUBAN_PULL_JUDGING_TIMEOUT_MS", default_value_t = 300)]
    pull_judging_timeout_ms: u64,
    /// Seconds a pull whose artefact is still being evaluated is held, at most, before it is
    /// refused as being evaluated.
    #[arg(
        long,
        env = "VAUBAN_PULL_EVALUATION_TIMEOUT_SECONDS",
        default_value_t = 20
    )]
    pull_evaluation_timeout_seconds: u64,
    /// Pulls held at once until their artefact is evaluated; one more is refused at once.
    #[arg(long, env = "VAUBAN_PULLS_WAITING_AT_ONCE", default_value_t = PULLS_WAITING_AT_ONCE)]
    pulls_waiting_at_once: usize,
}

/// The web session at `/api/session`, served when `DATABASE_URL` is set.
#[derive(clap::Args)]
struct IdentitySettings {
    /// The operator's principal, created at startup unless it exists; never overwritten.
    #[arg(
        long,
        env = "VAUBAN_BOOTSTRAP_PRINCIPAL",
        requires = "bootstrap_password"
    )]
    bootstrap_principal: Option<String>,
    #[arg(
        long,
        env = "VAUBAN_BOOTSTRAP_PASSWORD",
        hide_env_values = true,
        requires = "bootstrap_principal"
    )]
    bootstrap_password: Option<String>,
    #[command(flatten)]
    lifetime: LifetimeSettings,
    #[command(flatten)]
    totp: TotpSettings,
    /// The URL people reach Vauban at, such as `https://vauban.example`: its host is the
    /// passkeys' relying party, and its origin the only one they may answer from; unset, no
    /// passkey can be enrolled.
    #[arg(long, env = "VAUBAN_PUBLIC_URL")]
    public_url: Option<String>,
    /// The proxies in front of serve whose `X-Forwarded-For` names the client, as addresses or
    /// CIDR blocks, comma-separated; unset, the peer is the client.
    #[arg(long, env = "VAUBAN_TRUSTED_PROXIES", default_value = "")]
    trusted_proxies: TrustedProxies,
    /// A Pwned Passwords range endpoint, such as `https://api.pwnedpasswords.com`, every
    /// password a person chooses is checked against by the first five characters of its SHA-1;
    /// unset, none leaves the install.
    #[arg(long, env = "VAUBAN_BREACHED_PASSWORDS_URL")]
    breached_passwords_url: Option<String>,
    /// Requires a second factor of every local principal from install time: set once, while no
    /// administrator has decided the policy, which stands from then on.
    #[arg(long, env = "VAUBAN_SECOND_FACTORS_REQUIRED")]
    second_factors_required: bool,
    #[command(flatten)]
    provider: ProviderSettings,
}

/// The external identity provider people may also sign in through; the browser
/// returns to `VAUBAN_PUBLIC_URL`, which it requires.
#[derive(clap::Args)]
struct ProviderSettings {
    /// The provider's issuer URL, such as `https://id.example/realms/acme`; unset, none is offered.
    #[arg(
        long,
        env = "VAUBAN_OIDC_ISSUER",
        requires_all = ["oidc_client_id", "oidc_client_secret", "public_url"]
    )]
    oidc_issuer: Option<String>,
    /// The client the provider knows Vauban as.
    #[arg(long, env = "VAUBAN_OIDC_CLIENT_ID")]
    oidc_client_id: Option<String>,
    #[arg(long, env = "VAUBAN_OIDC_CLIENT_SECRET", hide_env_values = true)]
    oidc_client_secret: Option<String>,
    /// The ID-token claim a principal's name comes from, lowercased.
    #[arg(
        long,
        env = "VAUBAN_OIDC_NAME_CLAIM",
        default_value = "preferred_username"
    )]
    oidc_name_claim: String,
    /// An `acr` that asserts a second factor as `amr` does, while the install requires one.
    #[arg(long, env = "VAUBAN_OIDC_REQUIRED_ACR")]
    oidc_required_acr: Option<String>,
}

impl ProviderSettings {
    /// The configured provider, returning the browser under `public_url`; none if unconfigured.
    fn provider(
        &self,
        public_url: Option<&str>,
    ) -> Result<Option<OpenIdProvider>, Box<dyn std::error::Error>> {
        let Some(issuer) = &self.oidc_issuer else {
            return Ok(None);
        };
        let incomplete = "VAUBAN_OIDC_ISSUER needs VAUBAN_PUBLIC_URL, VAUBAN_OIDC_CLIENT_ID and \
                          VAUBAN_OIDC_CLIENT_SECRET";
        let (Some(public_url), Some(client_id), Some(client_secret)) =
            (public_url, &self.oidc_client_id, &self.oidc_client_secret)
        else {
            return Err(incomplete.into());
        };
        let redirect_uri = format!(
            "{}{PROVIDER_SIGN_IN_CALLBACK}",
            public_url.trim_end_matches('/')
        );
        let provider = OpenIdProvider::new(
            issuer,
            client_id,
            client_secret,
            &redirect_uri,
            &self.oidc_name_claim,
        )?;
        Ok(Some(provider))
    }
}

/// Advisory feeds, brought to the vintage of a mirror bundle.
#[derive(clap::Args)]
struct AdvisorySettings {
    /// The feeds to sync, as OSV names its ecosystems, comma-separated; unset, none is.
    #[arg(long, env = "VAUBAN_ADVISORY_FEEDS", value_delimiter = ',')]
    advisory_feeds: Vec<String>,
    /// A bundle laid out as OSV publishes its data: `<ecosystem>/all.zip`.
    #[arg(long, env = "VAUBAN_ADVISORY_MIRROR")]
    advisory_mirror: Option<PathBuf>,
    /// Where OSV serves its data, to download the feeds into the mirror path before importing
    /// them; unset, the bundle already there is imported.
    #[arg(long, env = "VAUBAN_ADVISORY_SOURCE")]
    advisory_source: Option<String>,
    /// The share of a feed's advisories, in percent, one complete sync may find it no longer lists,
    /// never fewer than ten, so 0 does not turn it off; a sync finding more drops none, and says so.
    #[arg(long, env = "VAUBAN_ADVISORY_UNLISTED_PERCENT", default_value_t = 10, value_parser = clap::value_parser!(u8).range(0..=100))]
    advisory_unlisted_percent: u8,
}

/// The keys TOTP secrets are kept encrypted under: read by serve to enrol and verify, by maintain
/// to reseal under the newest.
#[derive(clap::Args)]
struct TotpSettings {
    /// The keys, as `id=base64` of 32 bytes, comma-separated: the first encrypts, every one
    /// decrypts, so a key is rotated by listing a new one first; unset, nothing can be enrolled.
    #[arg(long, env = "VAUBAN_TOTP_KEYS", hide_env_values = true)]
    totp_keys: Option<String>,
}

impl TotpSettings {
    fn keyring(&self) -> Result<TotpKeyring, Box<dyn std::error::Error>> {
        Ok(match &self.totp_keys {
            Some(keys) => keys.parse()?,
            None => TotpKeyring::empty(),
        })
    }
}

/// How long a web session lives: read by serve to end one, by maintain to purge it.
#[derive(clap::Args)]
struct LifetimeSettings {
    /// Seconds a session lives unused; eight hours unless set.
    #[arg(long, env = "VAUBAN_SESSION_IDLE_SECONDS")]
    session_idle_seconds: Option<u64>,
    /// Seconds a session lives at most, however much it is used; seven days unless set.
    #[arg(long, env = "VAUBAN_SESSION_ABSOLUTE_SECONDS")]
    session_absolute_seconds: Option<u64>,
}

impl LifetimeSettings {
    fn lifetime(&self) -> SessionLifetime {
        let default = SessionLifetime::default();
        SessionLifetime {
            idle: self
                .session_idle_seconds
                .map_or(default.idle, Duration::from_secs),
            absolute: self
                .session_absolute_seconds
                .map_or(default.absolute, Duration::from_secs),
        }
    }
}

#[derive(clap::Args)]
struct DatabaseStorage {
    /// Bytes the PostgreSQL volume holds, as its operator declares them: checked for room for
    /// a second `finding` table. Unset, no room is checked.
    #[arg(
        long,
        env = "VAUBAN_DATABASE_STORAGE_BYTES",
        value_name = "VAUBAN_DATABASE_STORAGE_BYTES"
    )]
    database_storage_bytes: Option<NonZeroU64>,
}

/// The audit record's partitions, kept as the migration role — the only one holding DDL.
#[derive(clap::Args)]
struct AuditSettings {
    #[arg(long, env = "VAUBAN_MIGRATION_DATABASE_URL")]
    migration_database_url: String,
    /// The audit record, connected as the role that can only insert and read it.
    #[arg(long, env = "VAUBAN_AUDIT_DATABASE_URL")]
    audit_database_url: String,
    /// Months of audit record kept before their partitions are dropped; unset keeps them all.
    #[arg(long, env = "VAUBAN_AUDIT_RETENTION_MONTHS")]
    audit_retention_months: Option<u16>,
}

/// What signatures are checked against.
#[derive(clap::Args)]
struct SignatureSettings {
    /// A Sigstore `trusted_root.json` used in place of the one built in.
    #[arg(long, env = "VAUBAN_TRUSTED_ROOT")]
    trusted_root: Option<PathBuf>,
}

impl SignatureSettings {
    fn checks(&self) -> Result<SigstoreSignatures, String> {
        let Some(path) = &self.trusted_root else {
            let built_in = TrustRoot::from_json(SIGSTORE_PUBLIC_ROOT);
            return built_in
                .map(SigstoreSignatures::new)
                .map_err(|error| error.to_string());
        };
        let refused = |reason: String| format!("VAUBAN_TRUSTED_ROOT {}: {reason}", path.display());
        let json = std::fs::read(path).map_err(|error| refused(error.to_string()))?;
        TrustRoot::from_json(&json)
            .map(SigstoreSignatures::new)
            .map_err(|error| refused(error.to_string()))
    }
}

/// Months of partitions prepared ahead, so a write never finds its month missing.
const AUDIT_MONTHS_AHEAD: i32 = 2;

/// The hard limits on reading an image's layers; each unset one keeps its default.
#[derive(clap::Args)]
struct ExtractionSettings {
    #[arg(long, env = "VAUBAN_EXTRACTION_INFLATED_BYTES_PER_LAYER")]
    extraction_inflated_bytes_per_layer: Option<u64>,
    #[arg(long, env = "VAUBAN_EXTRACTION_INFLATED_BYTES_PER_IMAGE")]
    extraction_inflated_bytes_per_image: Option<u64>,
    #[arg(long, env = "VAUBAN_EXTRACTION_ENTRIES")]
    extraction_entries: Option<usize>,
    #[arg(long, env = "VAUBAN_EXTRACTION_PATH_DEPTH")]
    extraction_path_depth: Option<usize>,
    #[arg(long, env = "VAUBAN_EXTRACTION_PACKAGE_DATABASE_BYTES")]
    extraction_package_database_bytes: Option<u64>,
    #[arg(long, env = "VAUBAN_EXTRACTION_DURATION_SECONDS")]
    extraction_duration_seconds: Option<u64>,
}

impl ExtractionSettings {
    fn limits(&self) -> TraversalLimits {
        let default = TraversalLimits::default();
        TraversalLimits {
            inflated_bytes_per_layer: self
                .extraction_inflated_bytes_per_layer
                .unwrap_or(default.inflated_bytes_per_layer),
            inflated_bytes_per_image: self
                .extraction_inflated_bytes_per_image
                .unwrap_or(default.inflated_bytes_per_image),
            entries: self.extraction_entries.unwrap_or(default.entries),
            path_depth: self.extraction_path_depth.unwrap_or(default.path_depth),
            package_database_bytes: self
                .extraction_package_database_bytes
                .unwrap_or(default.package_database_bytes),
            duration: self
                .extraction_duration_seconds
                .map_or(default.duration, Duration::from_secs),
        }
    }
}

/// Where custody lives: the database that counts references, and the S3 durable store.
#[derive(clap::Args)]
struct DurableSettings {
    #[arg(long, env = "DATABASE_URL")]
    database_url: Option<String>,
    #[command(flatten)]
    store: StoreSettings,
}

/// The S3 durable store.
#[derive(Clone, clap::Args)]
struct StoreSettings {
    #[arg(long, env = "VAUBAN_S3_ENDPOINT")]
    s3_endpoint: Option<String>,
    #[arg(long, env = "VAUBAN_S3_REGION")]
    s3_region: Option<String>,
    #[arg(long, env = "VAUBAN_S3_BUCKET")]
    s3_bucket: Option<String>,
    #[arg(long, env = "VAUBAN_S3_ACCESS_KEY_ID")]
    s3_access_key_id: Option<String>,
    #[arg(long, env = "VAUBAN_S3_SECRET_ACCESS_KEY", hide_env_values = true)]
    s3_secret_access_key: Option<String>,
}

impl DurableSettings {
    async fn pool(&self) -> Result<PgPool, Box<dyn std::error::Error>> {
        let database_url = required(self.database_url.clone(), "DATABASE_URL")?;
        Ok(database_pool::database_pool()
            .connect(&database_url)
            .await?)
    }

    fn store(self) -> Result<S3BlobStore, String> {
        self.store.store()
    }

    fn manifests(&self) -> InstalledManifests {
        let store = self.store.clone().store().map(Arc::new);
        InstalledManifests(store.map_err(Arc::from))
    }
}

/// The manifests in the durable store; on an install without one, why none can be read.
#[derive(Clone)]
struct InstalledManifests(Result<Arc<S3BlobStore>, Arc<str>>);

impl InstalledManifests {
    fn stored(&self) -> Result<StoredImageManifests<S3BlobStore>, ManifestError> {
        self.0
            .clone()
            .map(StoredImageManifests::new)
            .map_err(|missing| ManifestError::StoreUnavailable(missing.to_string().into()))
    }
}

impl ImageManifests for InstalledManifests {
    async fn layers(
        &self,
        digest: &Digest,
        media_type: &str,
    ) -> Result<Option<Vec<Digest>>, ManifestError> {
        self.stored()?.layers(digest, media_type).await
    }

    async fn supplied_sbom(
        &self,
        digest: &Digest,
        media_type: &str,
    ) -> Result<Option<SuppliedDocument>, ManifestError> {
        self.stored()?.supplied_sbom(digest, media_type).await
    }

    async fn supplied_document(&self, digest: &Digest) -> Result<Vec<u8>, ManifestError> {
        self.stored()?.supplied_document(digest).await
    }
}

impl JsonDocuments for InstalledManifests {
    async fn read(
        &self,
        digest: &Digest,
        at_most: usize,
    ) -> Result<Option<Vec<u8>>, JsonDocumentError> {
        let store = self
            .0
            .clone()
            .map_err(|missing| JsonDocumentError(missing.to_string().into()))?;
        StoredJsonDocuments(store).read(digest, at_most).await
    }

    async fn declared_type(
        &self,
        digest: &Digest,
        at_most: u64,
    ) -> Result<ReadThrough, JsonDocumentError> {
        let store = self
            .0
            .clone()
            .map_err(|missing| JsonDocumentError(missing.to_string().into()))?;
        StoredJsonDocuments(store)
            .declared_type(digest, at_most)
            .await
    }
}

impl StoreSettings {
    fn is_named(&self) -> bool {
        [
            &self.s3_endpoint,
            &self.s3_region,
            &self.s3_bucket,
            &self.s3_access_key_id,
            &self.s3_secret_access_key,
        ]
        .iter()
        .any(|setting| setting.is_some())
    }

    fn store(self) -> Result<S3BlobStore, String> {
        Ok(S3BlobStore::connect(S3Settings {
            endpoint: store_setting(self.s3_endpoint, "VAUBAN_S3_ENDPOINT")?,
            region: store_setting(self.s3_region, "VAUBAN_S3_REGION")?,
            bucket: store_setting(self.s3_bucket, "VAUBAN_S3_BUCKET")?,
            access_key_id: store_setting(self.s3_access_key_id, "VAUBAN_S3_ACCESS_KEY_ID")?,
            secret_access_key: store_setting(
                self.s3_secret_access_key,
                "VAUBAN_S3_SECRET_ACCESS_KEY",
            )?,
        }))
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let command = Cmd::parse();
    let _telemetry = match service_of(&command) {
        Some(service) => Some(vauban_telemetry::install(service)?),
        None => None,
    };
    match command {
        Cmd::Serve {
            listen,
            stalled_connection_seconds,
            registry,
            identity,
        } => {
            let stall_limit = Duration::from_secs(stalled_connection_seconds);
            serve(listen, stall_limit, *registry, identity).await
        }
        Cmd::Work {
            listen,
            durable,
            extraction,
            audit_database_url,
            oci_upstream,
            npm_upstream,
            signatures,
        } => {
            work(
                listen,
                durable,
                extraction,
                &audit_database_url,
                &oci_upstream,
                &npm_upstream,
                signatures.checks()?,
            )
            .await
        }
        Cmd::Maintain {
            durable,
            audit,
            apply_declaration: true,
            repositories,
            ..
        } => {
            let declared = declarations(&repositories).map_err(|error| error.to_string())?;
            let pool = durable.pool().await?;
            let audit = PostgresAudit::new(
                PgPoolOptions::new()
                    .connect(&audit.audit_database_url)
                    .await?,
            );
            apply_repository_declaration(&pool, &audit, &declared).await
        }
        Cmd::Maintain {
            durable,
            gc_grace_seconds,
            signatures,
            audit,
            lifetime,
            totp,
            advisories,
            storage,
            ..
        } => {
            let upkeep = maintain_steps::Upkeep {
                durable,
                audit,
                lifetime,
                totp,
                signatures: signatures.checks()?,
                advisories,
                gc_grace: Duration::from_secs(gc_grace_seconds),
                database_storage: storage.database_storage_bytes,
            };
            upkeep.run().await
        }
        Cmd::Migrate {
            database_url,
            store,
            storage,
            patience_seconds,
        } => {
            let patience = Duration::from_secs(patience_seconds);
            migrate(
                &database_url,
                store,
                storage.database_storage_bytes,
                patience,
            )
            .await
        }
        Cmd::DumpOpenapi => dump_openapi(),
    }
}

/// The name a process's spans are exported under; none for a command whose stdout is its answer.
fn service_of(command: &Cmd) -> Option<&'static str> {
    match command {
        Cmd::Serve { .. } => Some("vauban-serve"),
        Cmd::Work { .. } => Some("vauban-work"),
        Cmd::Maintain { .. } => Some("vauban-maintain"),
        Cmd::Migrate { .. } => Some("vauban-migrate"),
        Cmd::DumpOpenapi => None,
    }
}

async fn serve(
    listen: SocketAddr,
    stall_limit: Duration,
    registry: RegistrySettings,
    identity: IdentitySettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut app: Router = vauban_api::router(contexts_openapi());
    let mut home = vauban_api::home_router(ApiHome::default());
    if registry.oci_enabled && registry.durable.database_url.is_none() {
        return Err(required(None, "DATABASE_URL").unwrap_err().into());
    }
    let pulled = Arc::new(PulledManifests::default());
    let unevaluated = Arc::new(HourlyPulls::default());
    let unavailable = Arc::new(HourlyPulls::default());
    let answers = Arc::new(vauban_api::Answers::default());
    let mut pull_log = None;
    let announcements = Arc::new(Announcements::default());
    let announcing_database = registry
        .durable
        .database_url
        .clone()
        .filter(|_| registry.oci_enabled);
    if registry.durable.database_url.is_some() {
        let proxies = identity.trusted_proxies.clone();
        let public_url = identity.public_url.clone();
        let pool = registry.durable.pool().await?;
        let audit_url = registry.audit_database_url.as_deref();
        let lifetime = identity.lifetime.lifetime();
        app = app.merge(lineage(pool.clone(), lifetime));
        let bearers = bearers(&pool, registry.token_signing_keys.as_deref())?;
        let (session_routes, offered) = web_session(
            pool.clone(),
            registry.durable.manifests(),
            identity,
            audit_url,
            bearers,
        )
        .await?;
        app = app.merge(session_routes);
        home = offered;
        if registry.oci_enabled {
            let (oci, observed) = oci_registry(
                registry,
                proxies,
                public_url,
                (pulled.clone(), unevaluated.clone(), unavailable.clone()),
                announcements.clone(),
                lifetime,
                answers.clone(),
            )
            .await?;
            app = app.merge(oci);
            pull_log = Some((
                PostgresPullLog::new(pool.clone()),
                PostgresUnevaluatedPulls::new(pool.clone()),
                PostgresUnavailablePulls::new(pool.clone()),
                (PostgresCacheSignals::new(pool), observed),
            ));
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
    let flusher = pull_log.map(
        |(log, unevaluated_log, unavailable_log, (cache_log, observed))| {
            let (pulled, unevaluated, unavailable) =
                (pulled.clone(), unevaluated.clone(), unavailable.clone());
            let replica = uuid::Uuid::now_v7();
            let cache_signals = HourlyCacheSignals::default();
            let stopped = move || {
                let mut flushing_stopped = flushing_stopped.clone();
                async move {
                    let _ = flushing_stopped.wait_for(|is_stopped| *is_stopped).await;
                }
            };
            tokio::spawn(async move {
                tokio::join!(
                    keep_flushing(&pulled, &log, PULL_FLUSH_PERIOD, stopped()),
                    keep_flushing_hourly_pulls(
                        &unevaluated,
                        &unevaluated_log,
                        replica,
                        PULL_FLUSH_PERIOD,
                        stopped(),
                    ),
                    keep_flushing_hourly_pulls(
                        &unavailable,
                        &unavailable_log,
                        replica,
                        PULL_FLUSH_PERIOD,
                        stopped(),
                    ),
                    keep_flushing_cache_signals(
                        &cache_signals,
                        || observed(),
                        &cache_log,
                        replica,
                        PULL_FLUSH_PERIOD,
                        stopped(),
                    ),
                );
            })
        },
    );
    let app = vauban_api::counting_answers(vauban_api::assembled(app), answers);
    serve_until(listener, app, stall_limit, stopping).await;
    let _ = stop_flushing.send(true);
    if let Some(flusher) = flusher {
        let _ = flusher.await;
    }

    Ok(())
}

/// Resolves on SIGINT, or on the SIGTERM the kubelet sends before the grace period runs out,
/// caught from the moment this is called.
fn termination() -> impl Future<Output = ()> {
    let mut sigterm =
        signal(SignalKind::terminate()).expect("a Unix process may listen for SIGTERM");
    async move {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
}

/// Delivers outbox events to the contexts that react to them, and exports the backlog.
async fn work(
    listen: SocketAddr,
    durable: DurableSettings,
    extraction: ExtractionSettings,
    audit_database_url: &str,
    oci_upstream: &OciUpstreamSettings,
    npm_upstream: &NpmUpstreamSettings,
    signatures: SigstoreSignatures,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = durable.pool().await?;
    let audit = PostgresAudit::new(PgPoolOptions::new().connect(audit_database_url).await?);
    let manifests = durable.manifests();
    let custody = Arc::new(Custody::new(durable.store()?, pool.clone()));
    let held_as_composer = composer(custody.clone(), pool.clone(), extraction.limits());
    let supplied_composer = composer(custody.clone(), pool.clone(), extraction.limits());
    let composer = composer(custody.clone(), pool.clone(), extraction.limits());
    let matching = ArtefactMatching {
        compositions: PostgresCompositionRecords::new(pool.clone()),
        ranges: PostgresAdvisoryRanges::new(pool.clone()),
        findings: PostgresFindings::new(pool.clone()),
        turns: PostgresMatchingTurns::new(pool.clone()),
    };
    let worker = Worker::new(pool.clone(), DELIVERY_LEASE)
        .subscribe(
            ARTEFACT_INGESTED,
            COMPOSITION,
            ArtefactIngestedHandler::new(composer),
        )
        .subscribe(
            ARTEFACT_HELD_AS,
            COMPOSITION,
            ArtefactHeldAsHandler::new(held_as_composer),
        )
        .subscribe(
            MAVEN_SBOM_SUPPLIED,
            COMPOSITION,
            MavenSbomSuppliedHandler::new(supplied_composer),
        )
        .subscribe(
            ARTEFACT_INGESTED,
            PROVENANCE,
            ProvenanceRecordingHandler::new(
                StoredAttestations::new(custody.clone(), PostgresPlacements::new(pool.clone())),
                PostgresProvenance::new(pool.clone()),
                signatures.clone(),
                PostgresPlacements::new(pool.clone()),
            ),
        )
        .subscribe(
            REPOSITORY_TRUST_CHANGED,
            PROVENANCE,
            TrustChangedKeyChecksHandler(key_checks(&custody, &pool, signatures.clone())),
        )
        .subscribe(
            KEY_CHECKS_PAGE,
            PROVENANCE,
            KeyChecksPageHandler(key_checks(&custody, &pool, signatures)),
        )
        .subscribe(
            COMPONENTS_EXTRACTED,
            INTEL,
            ComponentsExtractedHandler::new(matching),
        )
        .subscribe(
            FINDINGS_CHANGED,
            INTEL,
            FindingsChangedExposureHandler::new(exposure_refresh(pool.clone())),
        )
        .subscribe(
            HOLDINGS_CHANGED,
            INTEL,
            HoldingsChangedHandler::new(exposure_refresh(pool.clone())),
        )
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
                npm_upstream.pull_through(&pool)?,
            ),
        )
        .subscribe(
            REPOSITORY_HOLDINGS_CHANGED,
            INTEL,
            RepositoryHoldingsChangedHandler::new(exposure_pages(pool.clone())),
        )
        .subscribe(
            REPOSITORY_EXPOSURE_PAGE,
            INTEL,
            RepositoryExposurePageHandler::new(exposure_pages(pool.clone())),
        )
        .subscribe(
            EXPOSURE_REBUILD_REQUESTED,
            INTEL,
            ExposureRebuildRequestedHandler::new(exposure_pages(pool.clone())),
        )
        .subscribe(
            COMPOSITION_RECORDED,
            COMPOSITION,
            CompositionRecordedHandler::new(sbom_attachment(custody, pool.clone())),
        )
        .subscribe(
            FINDINGS_CHANGED,
            POLICY,
            FindingsChangedHandler::new(
                where_enforced_judging(
                    pool.clone(),
                    manifests.clone(),
                    PostgresUnjudgedArtefacts::new(pool.clone()),
                ),
                released_reevaluation(
                    pool.clone(),
                    manifests.clone(),
                    PostgresUnjudgedArtefacts::new(pool.clone()),
                ),
            ),
        )
        .subscribe(
            ARTEFACTS_UNJUDGED,
            POLICY,
            ArtefactsUnjudgedHandler::new(
                where_enforced_judging(pool.clone(), manifests.clone(), LeftToTheDelivery),
                released_reevaluation(pool.clone(), manifests.clone(), LeftToTheDelivery),
            ),
        )
        .subscribe(
            FINDINGS_MATCHED,
            POLICY,
            FindingsMatchedHandler::new(where_enforced_judging(
                pool.clone(),
                manifests.clone(),
                PostgresUnjudgedArtefacts::new(pool.clone()),
            )),
        )
        .subscribe(
            PROVENANCE_CHANGED,
            POLICY,
            ProvenanceChangedHandler::new(where_enforced_judging(
                pool.clone(),
                manifests.clone(),
                PostgresUnjudgedArtefacts::new(pool.clone()),
            )),
        )
        .subscribe(
            HOLDINGS_CHANGED,
            POLICY,
            PushedAgainHandler::new(
                PostgresArtefactHoldings::new(pool.clone()),
                PostgresKeptRefusals::new(pool.clone()),
            ),
        )
        .subscribe(
            FINDINGS_REBUILT,
            POLICY,
            FindingsRebuiltHandler::new(
                HeldRejudging {
                    holdings: PostgresArtefactHoldings::new(pool.clone()),
                    judging: artefact_judging(pool.clone(), manifests.clone()),
                    unjudged: PostgresUnjudgedArtefacts::new(pool.clone()),
                    pages: PostgresRejudgingPages::new(pool.clone(), VERDICT_INPUTS_CHANGED),
                },
                PostgresPolicies::new(pool.clone()),
                rebuilt_released_judging(pool.clone(), manifests.clone()),
            ),
        )
        .subscribe(
            COMPOSITION_UNDETERMINED,
            POLICY,
            CompositionUndeterminedHandler::new(where_enforced_judging(
                pool.clone(),
                manifests.clone(),
                PostgresUnjudgedArtefacts::new(pool.clone()),
            )),
        )
        .subscribe(
            VERDICT_INPUTS_CHANGED,
            POLICY,
            VerdictInputsChangedHandler::new(HeldRejudging {
                holdings: PostgresArtefactHoldings::new(pool.clone()),
                judging: artefact_judging(pool.clone(), manifests.clone()),
                unjudged: PostgresUnjudgedArtefacts::new(pool.clone()),
                pages: PostgresRejudgingPages::new(pool.clone(), VERDICT_INPUTS_CHANGED),
            }),
        )
        .subscribe(
            JUDGING_UPGRADED,
            POLICY,
            VerdictInputsChangedHandler::new(HeldRejudging {
                holdings: PostgresArtefactHoldings::new(pool.clone()),
                judging: artefact_judging(pool.clone(), manifests.clone()),
                unjudged: PostgresUnjudgedArtefacts::new(pool.clone()),
                pages: PostgresRejudgingPages::new(pool.clone(), JUDGING_UPGRADED),
            }),
        )
        .subscribe(
            POLICY_PREVIEW_PAGE,
            POLICY,
            PolicyPreviewPageHandler::new(PreviewPages {
                names: DeclaredRepositories(PostgresRepositories::new(pool.clone())),
                holdings: PostgresArtefactHoldings::new(pool.clone()),
                pulls: PostgresPullLog::new(pool.clone()),
                judging: artefact_judging(pool.clone(), manifests.clone()),
                policies: PostgresPolicies::new(pool.clone()),
                previews: PostgresPolicyPreviews::new(pool.clone()),
                attachments: read_attachments(&pool),
            }),
        )
        .subscribe(
            RELEASED_JUDGING,
            POLICY,
            ReleasedJudgingHandler::new(rebuilt_released_judging(pool.clone(), manifests.clone())),
        )
        .subscribe(
            ENFORCEMENT_ENABLED,
            POLICY,
            EnforcementEnabledHandler::new(newly_enforced_judging(pool.clone(), manifests.clone())),
        )
        .subscribe(
            REPOSITORY_TRUST_CHANGED,
            POLICY,
            RepositoryTrustChangedHandler::new(newly_enforced_judging(
                pool.clone(),
                manifests.clone(),
            )),
        )
        .subscribe(
            ENFORCED_REPOSITORY_JUDGING,
            POLICY,
            EnforcedRepositoryJudgingHandler::new(newly_enforced_judging(
                pool.clone(),
                manifests.clone(),
            )),
        )
        .subscribe(
            WAIVER_EXPIRY_REACHED,
            POLICY,
            WaiverExpiryReachedHandler::new(WaiverLapsing {
                authorisation: LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
                audit,
                waivers: PostgresWaivers::new(pool.clone()),
            }),
        );
    let worker = Arc::new(worker);
    let subscribers = worker.subscribers();
    assert_eq!(
        subscribers,
        outbox_subscribers(),
        "serve reads the outbox age of every subscriber work delivers to"
    );
    let backlog = Arc::new(Mutex::new(observed_samples(&pool, &subscribers).await?));
    let listener = tokio::net::TcpListener::bind(listen).await?;
    let stopping = termination();
    println!("vauban work listening on {}", listener.local_addr()?);
    let (observed, delivering) = (backlog.clone(), worker.clone());
    let metrics = axum::serve(
        listener,
        vauban_api::metrics(move || {
            let mut samples = observed.lock().expect(BACKLOG_UNPOISONED).clone();
            samples.extend(delivering.samples());
            samples
        }),
    );
    tokio::select! {
        () = worker.run_until(stopping) => {}
        () = observe_backlog(pool.clone(), subscribers, backlog) => {}
        () = keep_exposures_counted(PostgresExposures::new(pool)) => {}
        served = metrics => served?,
    }
    Ok(())
}

/// The S3 durable store, with every blob it holds recorded for reference counting.
type DurableStore = Custody<S3BlobStore>;

/// Composition's reaction to an ingested artefact: its layers, read from the durable store.
fn composer(
    store: Arc<DurableStore>,
    pool: PgPool,
    limits: TraversalLimits,
) -> Composer<
    StoredImageManifests<DurableStore>,
    Extractor<StoredLayerTraversal<DurableStore>, TemporaryRpmSqlite>,
    PostgresCompositionRecords,
    PostgresPlacements,
> {
    let traversal = StoredLayerTraversal::new(store.clone(), limits);
    Composer::new(
        StoredImageManifests::new(store),
        Extractor::new(traversal, TemporaryRpmSqlite::default()),
        PostgresCompositionRecords::new(pool.clone()),
        PostgresPlacements::new(pool),
    )
}

/// Composition's reaction to its own outcome: the canonical SBOM, attached through the registry.
fn sbom_attachment(
    custody: Arc<DurableStore>,
    pool: PgPool,
) -> SbomAttachment<PostgresCompositionRecords, ReferrerAttachment<PostgresManifests, DurableStore>>
{
    SbomAttachment::new(
        PostgresCompositionRecords::new(pool.clone()),
        ReferrerAttachment::new(PostgresManifests::new(pool), custody),
    )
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

/// Counts again what each advisory reaches whenever a previous release still running has changed it
/// without the severity or fix this one keeps.
async fn keep_exposures_counted(exposures: PostgresExposures) {
    loop {
        match exposures.recount_drifted().await {
            Ok(true) => tracing::info!("what each advisory reaches was counted again"),
            Ok(false) => {}
            Err(error) => tracing::warn!(%error, "what each advisory reaches cannot be counted"),
        }
        tokio::time::sleep(EXPOSURES_CHECK_PERIOD).await;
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

/// How long a promotion waits for the images its source does not hold: less than any client or
/// proxy waits for an answer.
const PROMOTION_PATIENCE: Duration = Duration::from_secs(20);

async fn oci_registry(
    settings: RegistrySettings,
    proxies: TrustedProxies,
    public_url: Option<String>,
    (pulled, unevaluated, unavailable): (Arc<PulledManifests>, Arc<HourlyPulls>, Arc<HourlyPulls>),
    announcements: Arc<Announcements>,
    lifetime: SessionLifetime,
    answers: Arc<vauban_api::Answers>,
) -> Result<(Router, ObservedCache), Box<dyn std::error::Error>> {
    let pool = settings.durable.pool().await?;
    let manifests = settings.durable.manifests();
    let repositories = PostgresRepositories::new(pool.clone());
    let names = declarations(&settings.repositories).map_err(|error| error.to_string())?;
    let audit_url = required(settings.audit_database_url, "VAUBAN_AUDIT_DATABASE_URL")?;
    let audit = PostgresAudit::new(PgPoolOptions::new().connect(&audit_url).await?);
    let grants = PostgresGrants::new(pool.clone());
    let trail = || {
        AuditedTrail::new(
            CachedAuthorisation::new(LocalAuthorisation::new(grants.clone()), DEFAULT_LIFETIME),
            audit.clone(),
        )
    };
    apply_repository_declaration(&pool, &audit, &names).await?;
    let keys: SigningKeys =
        required(settings.token_signing_keys, "VAUBAN_TOKEN_SIGNING_KEYS")?.parse()?;
    let tokens = PostgresTokens::new(pool.clone());
    let access = || {
        AuthorisedAccess::new(
            TokenIdentity::new(tokens.clone(), keys.clone(), DEFAULT_LIFETIME),
            CachedAuthorisation::new(LocalAuthorisation::new(grants.clone()), DEFAULT_LIFETIME),
        )
    };
    let promotion_access = access();
    let publication_access = access();
    let reading_access = access();
    let download_access = access();
    let tagging_access = access();
    let deprecation_access = access();
    let deployment_access = access();
    let maven_download_access = access();
    let access = access();
    let npm_identity = SecretBearerIdentity::new(
        TokenIdentity::new(tokens.clone(), keys.clone(), DEFAULT_LIFETIME),
        tokens.clone(),
        DEFAULT_LIFETIME,
    );
    let maven_identity = SecretBearerIdentity::new(
        TokenIdentity::new(tokens.clone(), keys.clone(), DEFAULT_LIFETIME),
        tokens.clone(),
        DEFAULT_LIFETIME,
    );
    let origin = PublicOrigin::new(public_url.as_deref(), proxies.clone());
    let token_endpoint = session::registry_token_router(RegistryTokenApi::new(
        tokens,
        PostgresSignInThrottle::new(pool.clone()),
        keys,
        proxies.clone(),
    ));
    let store = settings.durable.store()?;
    let cache = Arc::new(
        ReadCache::open(
            Custody::new(store, pool.clone()),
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
    let npm_pull_through = || settings.npm_upstream.pull_through(&pool);
    let enforcement = Arc::new(
        PullEnforcement::new(
            CurrentVerdictKeys::new(
                PostgresCompositionRecords::new(pool.clone()),
                PostgresFindings::new(pool.clone()),
                PostgresProvenance::new(pool.clone()),
                PostgresAdvisorySets::new(pool.clone()),
                PostgresVersionsInForce::new(pool.clone()),
            ),
            PostgresVerdictCache::new(pool.clone()),
            Arc::new(artefact_judging(pool.clone(), manifests.clone())),
            AnnouncedProgress(announcements),
            PullLimits {
                judging: Duration::from_millis(settings.pull_judging_timeout_ms),
                evaluation: Duration::from_secs(settings.pull_evaluation_timeout_seconds),
            },
        )
        .waiting_at_most(settings.pulls_waiting_at_once)
        .counting_hours_in(unevaluated, unavailable),
    );
    let maven = maven::router(
        Maven::new(
            maven_identity,
            TokenBasicCredentials::new(
                PostgresTokens::new(pool.clone()),
                PostgresSignInThrottle::new(pool.clone()),
            ),
            RegistryMavenRepositories::new(
                PostgresRepositories::new(pool.clone()),
                CachedAuthorisation::new(LocalAuthorisation::new(grants.clone()), DEFAULT_LIFETIME),
            ),
            RegistryMavenDeployments(MavenDeployment {
                repositories: PostgresRepositories::new(pool.clone()),
                access: deployment_access,
                uploads: cache.clone(),
                files: PostgresMavenFiles::new(pool.clone()),
                largest: LARGEST_MAVEN_FILE,
                withdrawal_window: WITHDRAWAL_WINDOW,
            }),
            RegistryMavenDownloads(MavenDownload {
                repositories: PostgresRepositories::new(pool.clone()),
                access: maven_download_access,
                files: PostgresMavenFiles::new(pool.clone()),
                store: cache.clone(),
                enforcement: enforcement.clone(),
                pull_through: MavenPullThrough::new(
                    upstream,
                    PostgresRemoteMavenVersions::new(pool.clone()),
                ),
            }),
        )
        .behind(proxies),
    );
    let npm = Npm::new(
        npm_identity,
        PostgresAuditNames::new(pool.clone()),
        RegistryNpmRepositories::new(
            PostgresRepositories::new(pool.clone()),
            CachedAuthorisation::new(LocalAuthorisation::new(grants.clone()), DEFAULT_LIFETIME),
        ),
        RegistryNpmPackages {
            publication: PackagePublication {
                repositories: PostgresRepositories::new(pool.clone()),
                access: publication_access,
                store: cache.clone(),
                versions: PostgresPackageVersions::new(pool.clone()),
                trail: trail(),
            },
            reading: PackageReading {
                repositories: PostgresRepositories::new(pool.clone()),
                access: reading_access,
                versions: PostgresPackageVersions::new(pool.clone()),
                pull_through: npm_pull_through()?,
            },
            download: PackageDownload {
                repositories: PostgresRepositories::new(pool.clone()),
                access: download_access,
                versions: PostgresPackageVersions::new(pool.clone()),
                store: cache.clone(),
                enforcement: enforcement.clone(),
                pull_through: npm_pull_through()?,
            },
            tagging: PackageTagging {
                repositories: PostgresRepositories::new(pool.clone()),
                access: tagging_access,
                versions: PostgresPackageVersions::new(pool.clone()),
                trail: trail(),
            },
            deprecation: PackageDeprecation {
                repositories: PostgresRepositories::new(pool.clone()),
                access: deprecation_access,
                versions: PostgresPackageVersions::new(pool.clone()),
                trail: trail(),
            },
        },
        FeedAdvisories::new(AdvisoriesAffecting::new(PostgresFiledAdvisories::new(
            pool.clone(),
        ))),
    );
    let npm = npm::router(npm.reached_through(origin.clone()));
    let promotions = oci::promotions_router(
        Promotions {
            repositories: PostgresRepositories::new(pool.clone()),
            manifests: PostgresManifests::new(pool.clone()),
            documents: manifests.clone(),
            images: FetchedImages {
                listed: ListedImages {
                    manifests: PostgresManifests::new(pool.clone()),
                    documents: manifests.clone(),
                },
                missing: RemoteFetches::new(
                    PostgresRepositories::new(pool.clone()),
                    PostgresManifests::new(pool.clone()),
                    cache.clone(),
                    downloads.clone(),
                ),
                patience: PROMOTION_PATIENCE,
            },
            trail: trail(),
            access: promotion_access,
            gate: NamedRefusals::new(
                artefact_judging(pool.clone(), manifests.clone()),
                PostgresAuditNames::new(pool.clone()),
            ),
        },
        SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
    );
    let trail = trail();
    let attachments = read_attachments(&pool);
    let manifests = PostgresManifests::new(pool);
    let (observed, counted) = (cache.clone(), enforcement.clone());
    let unavailable = enforcement.unavailable();
    let enforcement = AttachmentsBeside::new(attachments, enforcement, unavailable);
    let signalled = cache.clone();
    let signals: ObservedCache = Arc::new(move || {
        let statistics = signalled.statistics();
        CacheSignals {
            hits: statistics.hits,
            evictions: statistics.evictions,
            bypasses: statistics.bypasses,
        }
    });
    let oci = Oci::new(repositories, manifests, cache, downloads, trail, access)
        .recording_pulls_in(pulled)
        .reached_through(origin);
    let oci = match public_url {
        Some(public_url) => oci.addressing_denials_at(&public_url),
        None => oci,
    };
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
    ])?
    .merge(token_endpoint)
    .merge(promotions)
    .merge(vauban_api::metrics(move || {
        [
            observed.statistics().samples(),
            counted.samples(),
            answers.samples(),
        ]
        .concat()
    }));
    Ok((router, signals))
}

/// The read cache's running signals, as it reports them now.
type ObservedCache = Arc<dyn Fn() -> CacheSignals + Send + Sync>;

/// What provenance read as attached to an image, and where the registry holds that image.
fn read_attachments(
    pool: &PgPool,
) -> ReadAttachments<PostgresProvenance, PostgresArtefactHoldings, PostgresPlacements> {
    ReadAttachments::new(
        PostgresProvenance::new(pool.clone()),
        PostgresArtefactHoldings::new(pool.clone()),
        PostgresPlacements::new(pool.clone()),
    )
}

type VerdictKeys = CurrentVerdictKeys<
    PostgresCompositionRecords,
    PostgresFindings,
    PostgresProvenance,
    PostgresAdvisorySets,
    PostgresVersionsInForce,
>;

type Judging = ArtefactJudging<
    VerdictKeys,
    PostgresVerdictCache,
    PostgresCompositionRecords,
    StoredAwaitedCompositions<PostgresPlacements, InstalledManifests, PostgresCompositionRecords>,
    PostgresFindings,
    PostgresAdvisorySets,
    PostgresPolicies,
    PostgresWaivers,
    StandingEvidence<
        StandingsUnderTrust<PostgresProvenance, DeclaredRepositories>,
        ProvenancesUnderTrust<PostgresProvenance, PostgresPlacements>,
        PostgresPlacements,
        PostgresProvenance,
    >,
>;

type RebuiltReleased = RebuiltReleasedJudging<
    PostgresArtefactHoldings,
    Judging,
    PostgresUnjudgedArtefacts,
    PostgresReevaluations,
    PostgresReleasedJudgingPages,
>;

/// Every released artefact judged again after the findings were rebuilt, a page at a time.
fn rebuilt_released_judging(pool: PgPool, manifests: InstalledManifests) -> RebuiltReleased {
    RebuiltReleasedJudging {
        holdings: PostgresArtefactHoldings::new(pool.clone()),
        judging: artefact_judging(pool.clone(), manifests.clone()),
        unjudged: PostgresUnjudgedArtefacts::new(pool.clone()),
        reevaluations: PostgresReevaluations::new(pool.clone()),
        pages: PostgresReleasedJudgingPages::new(pool),
    }
}

/// The released holdings of artefacts whose findings changed, judged at once.
fn released_reevaluation<U>(
    pool: PgPool,
    manifests: InstalledManifests,
    unjudged: U,
) -> ReleasedReevaluation<PostgresArtefactHoldings, Judging, U, PostgresReevaluations> {
    ReleasedReevaluation {
        holdings: PostgresArtefactHoldings::new(pool.clone()),
        judging: artefact_judging(pool.clone(), manifests.clone()),
        unjudged,
        reevaluations: PostgresReevaluations::new(pool),
    }
}

/// Artefacts judged again in each repository that enforces policy and holds them.
fn exposure_refresh(pool: PgPool) -> ExposureRefresh<PostgresArtefactHoldings, PostgresExposures> {
    ExposureRefresh {
        holdings: PostgresArtefactHoldings::new(pool.clone()),
        exposures: PostgresExposures::new(pool),
    }
}

type KeyChecking = KeyChecks<
    PostgresProvenance,
    StoredAttestations<DurableStore, PostgresPlacements>,
    SigstoreSignatures,
>;

/// What checks signatures made with a key against the keys in force, a page at a time.
fn key_checks(
    custody: &Arc<DurableStore>,
    pool: &PgPool,
    signatures: SigstoreSignatures,
) -> KeyChecking {
    KeyChecks::new(
        PostgresProvenance::new(pool.clone()),
        StoredAttestations::new(custody.clone(), PostgresPlacements::new(pool.clone())),
        signatures,
    )
}

type Exposing = ExposurePages<
    PostgresArtefactHoldings,
    ExposureRefresh<PostgresArtefactHoldings, PostgresExposures>,
    PostgresExposurePages,
    PostgresExposures,
>;

fn exposure_pages(pool: PgPool) -> Exposing {
    ExposurePages {
        holdings: PostgresArtefactHoldings::new(pool.clone()),
        exposure: exposure_refresh(pool.clone()),
        queue: PostgresExposurePages::new(pool.clone()),
        counts: PostgresExposures::new(pool),
    }
}

fn where_enforced_judging<U>(
    pool: PgPool,
    manifests: InstalledManifests,
    unjudged: U,
) -> WhereEnforcedJudging<PostgresArtefactHoldings, Judging, U> {
    WhereEnforcedJudging {
        holdings: PostgresArtefactHoldings::new(pool.clone()),
        judging: artefact_judging(pool, manifests),
        unjudged,
    }
}

type NewlyEnforced = NewlyEnforcedJudging<
    PostgresArtefactHoldings,
    Judging,
    PostgresUnjudgedArtefacts,
    PostgresEnforcedRepositoryPages,
>;

/// What a repository that began enforcing policy already holds, judged a page at a time.
fn newly_enforced_judging(pool: PgPool, manifests: InstalledManifests) -> NewlyEnforced {
    NewlyEnforcedJudging {
        holdings: PostgresArtefactHoldings::new(pool.clone()),
        judging: artefact_judging(pool.clone(), manifests.clone()),
        unjudged: PostgresUnjudgedArtefacts::new(pool.clone()),
        pages: PostgresEnforcedRepositoryPages::new(pool),
    }
}

/// An artefact judged against its repository's policy as every input stands now, verifying no
/// signature or provenance until E2's 2.9 does.
fn artefact_judging(pool: PgPool, manifests: InstalledManifests) -> Judging {
    ArtefactJudging {
        keys: CurrentVerdictKeys::new(
            PostgresCompositionRecords::new(pool.clone()),
            PostgresFindings::new(pool.clone()),
            PostgresProvenance::new(pool.clone()),
            PostgresAdvisorySets::new(pool.clone()),
            PostgresVersionsInForce::new(pool.clone()),
        ),
        cache: PostgresVerdictCache::new(pool.clone()),
        compositions: PostgresCompositionRecords::new(pool.clone()),
        awaited: StoredAwaitedCompositions::new(
            PostgresPlacements::new(pool.clone()),
            manifests,
            PostgresCompositionRecords::new(pool.clone()),
        ),
        findings: PostgresFindings::new(pool.clone()),
        advisory_set: PostgresAdvisorySets::new(pool.clone()),
        policies: PostgresPolicies::new(pool.clone()),
        waivers: PostgresWaivers::new(pool.clone()),
        provenance: StandingEvidence {
            signatures: StandingsUnderTrust {
                kept: PostgresProvenance::new(pool.clone()),
                names: DeclaredRepositories(PostgresRepositories::new(pool.clone())),
            },
            provenances: ProvenancesUnderTrust {
                kept: PostgresProvenance::new(pool.clone()),
                held: PostgresPlacements::new(pool.clone()),
            },
            attachments: PostgresPlacements::new(pool.clone()),
            reading: PostgresProvenance::new(pool.clone()),
        },
    }
}

/// Makes a declared repository's grants what its declaration says, naming whom it skipped.
/// Applies the repository declaration in one turn: declares each repository, retires those it no
/// longer names, and declares their grants. A declaration naming no repository applies nothing.
async fn apply_repository_declaration(
    pool: &PgPool,
    audit: &PostgresAudit,
    declared: &[RepositoryDeclaration],
) -> Result<(), Box<dyn std::error::Error>> {
    if declared.is_empty() {
        eprintln!("vauban: the repository declaration names no repository; nothing applied");
        return Ok(());
    }
    let repositories = PostgresRepositories::new(pool.clone());
    let grants = PostgresGrants::new(pool.clone());
    let trail = AuditedTrail::new(
        CachedAuthorisation::new(LocalAuthorisation::new(grants.clone()), DEFAULT_LIFETIME),
        audit.clone(),
    );
    let turn = PostgresDeclarationTurns::new(pool.clone())
        .exclusive()
        .await?;
    declare_repositories(&repositories, &trail, declared).await?;
    retire_undeclared_repositories(&repositories, &trail, declared).await?;
    let principals = PostgresPrincipals::new(pool.clone());
    for repository in declared {
        declare_grants(&repositories, &principals, &grants, repository).await?;
    }
    drop(turn);
    Ok(())
}

async fn declare_grants(
    repositories: &PostgresRepositories,
    principals: &PostgresPrincipals,
    grants: &PostgresGrants,
    declared: &RepositoryDeclaration,
) -> Result<(), Box<dyn std::error::Error>> {
    let repository = repositories
        .find(&declared.name)
        .await?
        .ok_or("a repository just declared is kept")?;
    let mut holders: Vec<(Action, Holder)> = declared
        .grants
        .iter()
        .flat_map(|(action, names)| {
            names
                .iter()
                .map(|name| (*action, Holder::Named(name.clone())))
        })
        .collect();
    if declared.is_anonymous_readable {
        holders.push((Action::Read, Holder::Anyone));
    }
    let resource = Resource::repository(repository.id().as_uuid());
    let skipped = declare_repository_grants(principals, grants, resource, &holders).await?;
    for name in skipped {
        eprintln!(
            "vauban: `{}` grants to `{name}`, whom no principal is named; skipped",
            declared.name
        );
    }
    Ok(())
}

/// Who a bearer token names, where the install issues tokens; nobody where it issues none.
struct Bearers(Option<TokenIdentity<PostgresTokens>>);

impl Identity for Bearers {
    async fn resolve(&self, bearer: &str) -> Result<Option<Caller>, IdentityError> {
        match &self.0 {
            Some(identity) => identity.resolve(bearer).await,
            None => Ok(None),
        }
    }
}

fn bearers(pool: &PgPool, signing_keys: Option<&str>) -> Result<Bearers, InvalidSigningKeys> {
    let keys = signing_keys.map(str::parse::<SigningKeys>).transpose()?;
    Ok(Bearers(keys.map(|keys| {
        TokenIdentity::new(PostgresTokens::new(pool.clone()), keys, DEFAULT_LIFETIME)
    })))
}

async fn web_session(
    pool: PgPool,
    manifests: InstalledManifests,
    settings: IdentitySettings,
    audit_url: Option<&str>,
    bearers: Bearers,
) -> Result<(Router, Router), Box<dyn std::error::Error>> {
    let principals = PostgresPrincipals::new(pool.clone());
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    let passwords = Argon2Passwords::new(cores);
    if let (Some(name), Some(password)) = (
        &settings.bootstrap_principal,
        settings.bootstrap_password.clone(),
    ) {
        let name: PrincipalName = name.parse()?;
        let created =
            bootstrap_principal(&principals, &passwords, &name, &Password::new(password)).await?;
        let outcome = if created {
            "created"
        } else {
            "exists, left as it is"
        };
        println!("vauban serve: the operator's principal `{name}` {outcome}");
        appoint_install_administrator(&principals, &PostgresGrants::new(pool.clone()), &name)
            .await?;
    }
    let lifetime = settings.lifetime.lifetime();
    let keyring = settings.totp.keyring()?;
    let relying_party = || {
        settings
            .public_url
            .as_deref()
            .map(str::parse::<PasskeyRelyingParty>)
            .transpose()
    };
    let session_api = SessionApi::new(
        principals,
        PostgresSessions::new(pool.clone()),
        passwords.clone(),
        PostgresSignInThrottle::new(pool.clone()),
        lifetime,
        settings.trusted_proxies.clone(),
    )
    .challenging_second_factors(
        PostgresPendingSessions::new(pool.clone()),
        PostgresTotpFactors::new(pool.clone()),
        PostgresPasskeys::new(pool.clone()),
        keyring.clone(),
    );
    let Some(url) = audit_url else {
        println!(
            "vauban serve: tokens, invitations, sign-up, second factors, their policy and their \
             reset, and the identity provider are off until VAUBAN_AUDIT_DATABASE_URL is set"
        );
        return Ok((
            session::router(session_api),
            vauban_api::home_router(ApiHome::default()),
        ));
    };
    let audit_pool = PgPoolOptions::new().connect(url).await?;
    let audit = PostgresAudit::new(audit_pool.clone());
    let authorisation = || {
        CachedAuthorisation::new(
            LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
            DEFAULT_LIFETIME,
        )
    };
    if settings.second_factors_required {
        require_second_factors_from_install(
            &PostgresSecondFactorPolicy::new(pool.clone()),
            &authorisation(),
            &audit,
        )
        .await?;
    }
    let registry_host = settings
        .public_url
        .as_deref()
        .map(str::parse::<RegistryHost>)
        .transpose()?;
    let tokens = TokensApi::new(
        PostgresSessions::new(pool.clone()),
        lifetime,
        PostgresPrincipals::new(pool.clone()),
        PostgresTokens::new(pool.clone()),
        authorisation(),
        audit.clone(),
        DeclaredRepositories(PostgresRepositories::new(pool.clone())),
    )
    .serving_registry(registry_host.clone());
    let session_proof = SessionProofApi::new(
        PostgresSessions::new(pool.clone()),
        lifetime,
        PostgresPrincipals::new(pool.clone()),
        passwords.clone(),
        PostgresTotpFactors::new(pool.clone()),
        keyring.clone(),
        PostgresSignInThrottle::new(pool.clone()),
        authorisation(),
        audit.clone(),
        settings.trusted_proxies.clone(),
    );
    let session_api =
        session_api.following_second_factor_policy(PostgresSecondFactorPolicy::new(pool.clone()));
    let provider_sign_in = settings
        .provider
        .provider(settings.public_url.as_deref())?
        .map(|provider| {
            ProviderSignInApi::new(
                provider,
                PostgresProviderPrincipals::new(pool.clone()),
                PostgresProviderSignIns::new(pool.clone()),
                PostgresSessions::new(pool.clone()),
                PostgresSecondFactorPolicy::new(pool.clone()),
                authorisation(),
                audit.clone(),
            )
            .requiring_context(settings.provider.oidc_required_acr.clone())
        });
    let session_api = match provider_sign_in {
        Some(_) => session_api.offering_provider_sign_in(),
        None => session_api,
    };
    let enrolment = EnrolmentApi::new(
        PostgresPendingSessions::new(pool.clone()),
        PostgresSessions::new(pool.clone()),
        PostgresSignInThrottle::new(pool.clone()),
        PostgresTotpFactors::new(pool.clone()),
        keyring.clone(),
        PostgresPasskeys::new(pool.clone()),
        PostgresRecoveryCodes::new(pool.clone()),
        authorisation(),
        audit.clone(),
    )
    .enrolling_passkeys(
        PostgresPasskeyCeremonies::new(pool.clone()),
        relying_party()?,
    );
    let second_factors = SecondFactorsApi::new(
        PostgresSessions::new(pool.clone()),
        lifetime,
        PostgresTotpFactors::new(pool.clone()),
        keyring,
        PostgresRecoveryCodes::new(pool.clone()),
        PostgresSignInThrottle::new(pool.clone()),
        authorisation(),
        audit.clone(),
    )
    .enrolling_passkeys(
        PostgresPasskeys::new(pool.clone()),
        PostgresPasskeyCeremonies::new(pool.clone()),
        relying_party()?,
    )
    .following_second_factor_policy(PostgresSecondFactorPolicy::new(pool.clone()));
    let passkey_sign_in = PasskeySignInApi::new(
        PostgresPendingSessions::new(pool.clone()),
        PostgresSessions::new(pool.clone()),
        PostgresSignInThrottle::new(pool.clone()),
        PostgresPasskeys::new(pool.clone()),
        PostgresPasskeyCeremonies::new(pool.clone()),
        relying_party()?,
        authorisation(),
        audit.clone(),
    );
    let recovery = RecoveryApi::new(
        PostgresPendingSessions::new(pool.clone()),
        PostgresSessions::new(pool.clone()),
        PostgresSignInThrottle::new(pool.clone()),
        PostgresRecoveryCodes::new(pool.clone()),
        authorisation(),
        audit.clone(),
    );
    let reset = SecondFactorResetApi::new(
        PostgresSessions::new(pool.clone()),
        lifetime,
        PostgresPrincipals::new(pool.clone()),
        PostgresSecondFactorReset::new(pool.clone()),
        authorisation(),
        audit.clone(),
    );
    let policy = SecondFactorPolicyApi::new(
        PostgresSessions::new(pool.clone()),
        lifetime,
        PostgresSecondFactorPolicy::new(pool.clone()),
        authorisation(),
        audit.clone(),
    );
    let corpus = || {
        settings
            .breached_passwords_url
            .as_deref()
            .map(PwnedPasswordsRange::new)
    };
    let invitations = InvitationsApi::new(
        PostgresSessions::new(pool.clone()),
        lifetime,
        PostgresInvitations::new(pool.clone()),
        passwords.clone(),
        PostgresSignInThrottle::new(pool.clone()),
        authorisation(),
        audit.clone(),
        settings.trusted_proxies.clone(),
    )
    .checking_breaches(corpus())
    .following_second_factor_policy(
        PostgresPendingSessions::new(pool.clone()),
        PostgresSecondFactorPolicy::new(pool.clone()),
    );
    let invitations = match settings.public_url.as_deref() {
        Some(public_url) => invitations.linking_at(public_url),
        None => invitations,
    };
    let password_resets = PasswordResetsApi::new(
        PostgresSessions::new(pool.clone()),
        lifetime,
        PostgresPasswordResets::new(pool.clone()),
        passwords.clone(),
        PostgresSignInThrottle::new(pool.clone()),
        authorisation(),
        audit.clone(),
        settings.trusted_proxies.clone(),
    )
    .checking_breaches(corpus());
    let password_resets = match settings.public_url.as_deref() {
        Some(public_url) => password_resets.linking_at(public_url),
        None => password_resets,
    };
    let sign_up = SignUpApi::new(
        PostgresSessions::new(pool.clone()),
        lifetime,
        PostgresSignUps::new(pool.clone()),
        passwords,
        PostgresSignInThrottle::new(pool.clone()),
        authorisation(),
        audit.clone(),
        settings.trusted_proxies,
    )
    .checking_breaches(corpus());
    let routes = session::router(session_api.offering_sign_up(PostgresSignUps::new(pool.clone())))
        .merge(session::tokens_router(tokens))
        .merge(session::session_proof_router(session_proof))
        .merge(session::invitations_router(invitations))
        .merge(session::password_resets_router(password_resets))
        .merge(session::sign_up_router(sign_up))
        .merge(session::second_factors_router(second_factors))
        .merge(session::enrolment_router(enrolment))
        .merge(session::recovery_router(recovery))
        .merge(session::passkey_sign_in_router(passkey_sign_in))
        .merge(session::principals_router(PrincipalsApi::new(
            PostgresSessions::new(pool.clone()),
            lifetime,
            PostgresPrincipals::new(pool.clone()),
            authorisation(),
        )))
        .merge(session::second_factor_reset_router(reset))
        .merge(session::second_factor_policy_router(policy))
        .merge(session::audit_router(AuditApi::new(
            PostgresSessions::new(pool.clone()),
            lifetime,
            authorisation(),
            PostgresAuditRecords::new(audit_pool.clone()),
            PostgresAuditNames::new(pool.clone()),
            DeclaredRepositories(PostgresRepositories::new(pool.clone())),
        )))
        .merge(denials_router(DenialsApi::new(
            PostgresDenials::new(pool.clone()),
            AuthorisedDenialAccess::new(authorisation()),
            KeptOrForeseen {
                keys: CurrentVerdictKeys::new(
                    PostgresCompositionRecords::new(pool.clone()),
                    PostgresFindings::new(pool.clone()),
                    PostgresProvenance::new(pool.clone()),
                    PostgresAdvisorySets::new(pool.clone()),
                    PostgresVersionsInForce::new(pool.clone()),
                ),
                cache: PostgresVerdictCache::new(pool.clone()),
                placements: ReadablePlacements::new(
                    PostgresPlacements::new(pool.clone()),
                    PostgresRepositories::new(pool.clone()),
                    RegistryReading::new(authorisation()),
                ),
                judging: artefact_judging(pool.clone(), manifests.clone()),
            },
            SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
            PostgresAuditNames::new(pool.clone()),
        )))
        .merge(vauban_api::frame_router(
            frame::InstallFrame::new(pool.clone()),
            SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
            AuthorisedAdministration::new(authorisation()),
        ))
        .merge(vauban_api::getting_started_router(
            frame::InstallFrame::new(pool.clone()),
            overview::InstallOverview::new(
                pool.clone(),
                PostgresAuditRecords::new(audit_pool.clone()),
                outbox_subscribers(),
            ),
            registry_host.map(|host| host.to_string()),
            SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
            AuthorisedAdministration::new(authorisation()),
        ))
        .merge(vauban_api::overview_router(
            overview::InstallOverview::new(
                pool.clone(),
                PostgresAuditRecords::new(audit_pool),
                outbox_subscribers(),
            ),
            SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
            AuthorisedAdministration::new(authorisation()),
        ))
        .merge(storage_http::outbound_destinations_router(
            outbound::InstallDestinations::new(PostgresRepositories::new(pool.clone())),
            SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
            StorageAdministration::new(authorisation()),
        ))
        .merge(storage_http::cache_signals_router(
            PostgresCacheSignals::new(pool.clone()),
            SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
            StorageAdministration::new(authorisation()),
        ))
        .merge(intel_http::advisory_feeds_router(AdvisoryFeedsApi::new(
            PostgresAdvisorySets::new(pool.clone()),
            AuthorisedFeedsAccess::new(authorisation()),
            SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
        )))
        .merge(intel_http::findings_register_router(
            intel_http::FindingsRegisterApi::new(
                AuthorisedFeedsAccess::new(authorisation()),
                RegistryReading::new(authorisation()),
                PostgresFindings::new(pool.clone()),
                PostgresArtefactHoldings::new(pool.clone()),
                LiveWaivers::new(PostgresWaivers::new(pool.clone())),
                PostgresAdvisorySets::new(pool.clone()),
                SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
            ),
        ))
        .merge(intel_http::affected_router(intel_http::AffectedApi::new(
            AffectedBy::new(
                AuthorisedFeedsAccess::new(authorisation()),
                PostgresAdvisoryResolution::new(pool.clone()),
                PostgresFindings::new(pool.clone()),
                PostgresCompositionRecords::new(pool.clone()),
                PostgresArtefactHoldings::new(pool.clone()),
            ),
            SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
        )))
        .merge(repositories_router(RepositoriesApi::new(
            PostgresRepositories::new(pool.clone()),
            RegistryReading::new(authorisation()),
            RegistryReading::new(authorisation()),
            PostgresManifests::new(pool.clone()),
            SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
        )))
        .merge(policy_http::artefact_verdicts_router(
            policy_http::ArtefactVerdictsApi::new(
                ReadablePlacements::new(
                    PostgresPlacements::new(pool.clone()),
                    PostgresRepositories::new(pool.clone()),
                    RegistryReading::new(authorisation()),
                ),
                artefact_judging(pool.clone(), manifests.clone()),
                read_attachments(&pool),
                AuthorisedWaiverAccess::new(authorisation()),
                PromotionPreviews {
                    placements: ReadablePlacements::new(
                        PostgresPlacements::new(pool.clone()),
                        PostgresRepositories::new(pool.clone()),
                        RegistryReading::new(authorisation()),
                    ),
                    repositories: PostgresRepositories::new(pool.clone()),
                    promoting: RegistryReading::new(authorisation()),
                    images: (),
                    preview: (),
                },
                SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
            ),
        ))
        .merge(policy_http::verdict_by_reference_router(
            policy_http::VerdictByReferenceApi::new(
                ReadablePlacements::new(
                    PostgresPlacements::new(pool.clone()),
                    PostgresRepositories::new(pool.clone()),
                    RegistryReading::new(authorisation()),
                ),
                artefact_judging(pool.clone(), manifests.clone()),
                read_attachments(&pool),
                AuthorisedWaiverAccess::new(authorisation()),
                PromotionPreviews {
                    placements: ReadablePlacements::new(
                        PostgresPlacements::new(pool.clone()),
                        PostgresRepositories::new(pool.clone()),
                        RegistryReading::new(authorisation()),
                    ),
                    repositories: PostgresRepositories::new(pool.clone()),
                    promoting: RegistryReading::new(authorisation()),
                    images: (),
                    preview: (),
                },
                SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
                bearers,
            ),
        ))
        .merge(policy_http::artefact_waivers_router(
            policy_http::ArtefactWaiversApi::new(
                ReadablePlacements::new(
                    PostgresPlacements::new(pool.clone()),
                    PostgresRepositories::new(pool.clone()),
                    RegistryReading::new(authorisation()),
                ),
                PostgresFindings::new(pool.clone()),
                PostgresWaivers::new(pool.clone()),
                SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
            ),
        ))
        .merge(composition_http::artefact_composition_router(
            composition_http::ArtefactCompositionApi::new(
                ReadablePlacements::new(
                    PostgresPlacements::new(pool.clone()),
                    PostgresRepositories::new(pool.clone()),
                    RegistryReading::new(authorisation()),
                ),
                PostgresCompositionRecords::new(pool.clone()),
                SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
            ),
        ))
        .merge(intel_http::artefact_findings_router(
            intel_http::ArtefactFindingsApi::new(
                ReadablePlacements::new(
                    PostgresPlacements::new(pool.clone()),
                    PostgresRepositories::new(pool.clone()),
                    RegistryReading::new(authorisation()),
                ),
                PostgresFindings::new(pool.clone()),
                SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
            ),
        ))
        .merge(oci::artefact_promotion_router(
            oci::ArtefactPromotionApi::new(
                ReadablePlacements::new(
                    PostgresPlacements::new(pool.clone()),
                    PostgresRepositories::new(pool.clone()),
                    RegistryReading::new(authorisation()),
                ),
                PostgresRepositories::new(pool.clone()),
                RegistryReading::new(authorisation()),
                ListedImages {
                    manifests: PostgresManifests::new(pool.clone()),
                    documents: manifests.clone(),
                },
                NamedRefusals::new(
                    artefact_judging(pool.clone(), manifests.clone()),
                    PostgresAuditNames::new(pool.clone()),
                ),
                SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
            ),
        ))
        .merge(oci::indexed_images_router(oci::IndexedImagesApi::new(
            IndexedImages {
                placements: ReadablePlacements::new(
                    PostgresPlacements::new(pool.clone()),
                    PostgresRepositories::new(pool.clone()),
                    RegistryReading::new(authorisation()),
                ),
                holders: PostgresPlacements::new(pool.clone()),
                documents: manifests.clone(),
            },
            SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
        )))
        .merge(oci::artefacts_router(oci::ArtefactsApi::new(
            ReadablePlacements::new(
                PostgresPlacements::new(pool.clone()),
                PostgresRepositories::new(pool.clone()),
                RegistryReading::new(authorisation()),
            ),
            ListFacts {
                verdicts: AttachedStates {
                    states: PageVerdicts::new(
                        PostgresCompositionRecords::new(pool.clone()),
                        PostgresFindings::new(pool.clone()),
                        PostgresProvenance::new(pool.clone()),
                        PostgresAdvisorySets::new(pool.clone()),
                        PostgresPolicies::new(pool.clone()),
                        PostgresWaivers::new(pool.clone()),
                        PostgresVerdictCache::new(pool.clone()),
                    ),
                    attachments: read_attachments(&pool),
                },
                compositions: PostgresCompositionRecords::new(pool.clone()),
                signatures: SignaturesKept(PostgresProvenance::new(pool.clone())),
            },
            vauban_composition::contract::composition_of,
            vauban_intel::contract::findings_of,
            vauban_provenance::contract::provenance_of,
            vauban_provenance::contract::signatures_of,
            SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
        )))
        .merge(oci::repository_enforcement_router(
            oci::EnforcementApi::new(
                PostgresRepositories::new(pool.clone()),
                RegistryReading::new(authorisation()),
                RegistryReading::new(authorisation()),
                EnforcementPreview {
                    holdings: PostgresArtefactHoldings::new(pool.clone()),
                    pulls: PostgresPullLog::new(pool.clone()),
                    judging: artefact_judging(pool.clone(), manifests.clone()),
                    advisory_sets: PostgresAdvisorySets::new(pool.clone()),
                    attachments: read_attachments(&pool),
                },
                AuditedTrail::new(authorisation(), audit.clone()),
                SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
            ),
        ))
        .merge(advisory_set_changes_router(AdvisorySetChangesApi::new(
            PostgresAdvisorySets::new(pool.clone()),
            PostgresReevaluations::new(pool.clone()),
            PostgresDenials::new(pool.clone()),
            AuthorisedDenialAccess::new(authorisation()),
            SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
        )))
        .merge(waivers_router(WaiversApi::new(
            PostgresWaivers::new(pool.clone()),
            AuthorisedWaiverAccess::new(authorisation()),
            DeclaredRepositories(PostgresRepositories::new(pool.clone())),
            PostgresFindings::new(pool.clone()),
            authorisation(),
            audit.clone(),
            SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
        )))
        .merge(provenance_http::artefact_provenance_router(
            provenance_http::ArtefactProvenanceApi::new(
                ReadablePlacements::new(
                    PostgresPlacements::new(pool.clone()),
                    PostgresRepositories::new(pool.clone()),
                    RegistryReading::new(authorisation()),
                ),
                PostgresProvenance::new(pool.clone()),
                SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
            ),
        ))
        .merge(repository_trust_router(RepositoryTrustApi::new(
            PostgresTrustPolicies::new(pool.clone()),
            DeclaredRepositories(PostgresRepositories::new(pool.clone())),
            authorisation(),
            audit.clone(),
            SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
        )))
        .merge(artefact_signatures_router(ArtefactSignaturesApi::new(
            ReadablePlacements::new(
                PostgresPlacements::new(pool.clone()),
                PostgresRepositories::new(pool.clone()),
                RegistryReading::new(authorisation()),
            ),
            PostgresProvenance::new(pool.clone()),
            PostgresTrustPolicies::new(pool.clone()),
            SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
        )))
        .merge(policy_router(PolicyApi::new(
            PostgresPolicies::new(pool.clone()),
            authorisation(),
            audit,
            SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
            PostgresAuditNames::new(pool.clone()),
        )))
        .merge(policy_previews_router(PolicyPreviewsApi::new(
            DraftPreview {
                authorisation: authorisation(),
                advisory_sets: PostgresAdvisorySets::new(pool.clone()),
                policies: PostgresPolicies::new(pool.clone()),
                previews: PostgresPolicyPreviews::new(pool.clone()),
            },
            SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
            PostgresAuditNames::new(pool.clone()),
        )));
    let offered = vauban_api::offering_home_router(
        home::offered(),
        SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
        AuthorisedAdministration::new(authorisation()),
    );
    Ok(match provider_sign_in {
        Some(api) => (routes.merge(session::provider_sign_in_router(api)), offered),
        None => (routes, offered),
    })
}

/// The registry's declared repositories, as the names a token's scope may give.
struct DeclaredRepositories(PostgresRepositories);

impl RepositoryDirectory for DeclaredRepositories {
    async fn id_of(&self, name: &str) -> Result<Option<uuid::Uuid>, IdentityStoreError> {
        let Ok(name) = name.parse() else {
            return Ok(None);
        };
        let found = self.0.find(&name).await.map_err(directory_error)?;
        Ok(found
            .filter(|repository| repository.declared_by().is_none())
            .map(|repository| repository.id().as_uuid()))
    }

    async fn name_of(&self, id: uuid::Uuid) -> Result<Option<String>, IdentityStoreError> {
        let name = self
            .0
            .name_of(RepositoryId::from_uuid(id))
            .await
            .map_err(directory_error)?;
        Ok(name.map(|name| name.to_string()))
    }

    async fn declared(&self) -> Result<Vec<DeclaredRepository>, IdentityStoreError> {
        let listed = self.0.listed().await.map_err(directory_error)?;
        Ok(listed
            .iter()
            .map(|repository| DeclaredRepository {
                id: repository.id().as_uuid(),
                name: repository.name().to_string(),
                ecosystem: client_ecosystem(repository.ecosystem()),
                shape: repository_shape(repository.kind()),
                members: members_of(&listed, repository),
            })
            .collect())
    }
}

/// A virtual repository's members among `listed`, in the order a pull resolves through them.
fn members_of(listed: &[Repository], repository: &Repository) -> Vec<DeclaredMember> {
    let named = repository
        .members()
        .iter()
        .filter_map(|member| listed.iter().find(|kept| kept.name() == member))
        .cloned()
        .collect();
    ResolutionOrder::new(named)
        .repositories()
        .iter()
        .map(|member| DeclaredMember {
            name: member.name().to_string(),
            authority: member.authority().as_uuid(),
            authority_name: listed
                .iter()
                .find(|kept| kept.id() == member.authority())
                .map_or_else(|| member.name().to_string(), |kept| kept.name().to_string()),
        })
        .collect()
}

fn client_ecosystem(ecosystem: Ecosystem) -> ClientEcosystem {
    match ecosystem {
        Ecosystem::Oci => ClientEcosystem::Oci,
        Ecosystem::Npm => ClientEcosystem::Npm,
        Ecosystem::Maven => ClientEcosystem::Maven,
    }
}

fn repository_shape(kind: RepositoryKind) -> RepositoryShape {
    match kind {
        RepositoryKind::Local => RepositoryShape::Local,
        RepositoryKind::Remote => RepositoryShape::Remote,
        RepositoryKind::Virtual => RepositoryShape::Virtual,
    }
}

impl TrustingRepositoryNames for DeclaredRepositories {
    async fn name_of(
        &self,
        authority: uuid::Uuid,
    ) -> Result<Option<String>, RepositoriesUnavailable> {
        let name = self
            .0
            .name_of(RepositoryId::from_uuid(authority))
            .await
            .map_err(|error| RepositoriesUnavailable(Box::new(error)))?;
        Ok(name.map(|name| name.to_string()))
    }
}

impl RepositoryAuthorities for DeclaredRepositories {
    async fn authority_named(
        &self,
        name: &str,
    ) -> Result<Option<uuid::Uuid>, RepositoriesUnavailable> {
        let Ok(name) = name.parse() else {
            return Ok(None);
        };
        let found = self
            .0
            .find(&name)
            .await
            .map_err(|error| RepositoriesUnavailable(Box::new(error)))?;
        Ok(found
            .filter(|repository| repository.declared_by().is_none())
            .map(|repository| repository.id().as_uuid()))
    }
}

impl RepositoryNames for DeclaredRepositories {
    async fn declared(&self) -> Result<Vec<(uuid::Uuid, String)>, RepositoryNamesError> {
        let declared = self
            .0
            .declared()
            .await
            .map_err(|error| RepositoryNamesError(Box::new(error)))?;
        Ok(declared
            .into_iter()
            .map(|(id, name)| (id.as_uuid(), name.to_string()))
            .collect())
    }
}

fn directory_error(error: RepositoriesError) -> IdentityStoreError {
    IdentityStoreError(error.to_string())
}

fn store_setting(value: Option<String>, name: &str) -> Result<String, String> {
    value.ok_or_else(|| format!("{name} must be set with the rest of the durable store"))
}

fn required(value: Option<String>, name: &str) -> Result<String, String> {
    value.ok_or_else(|| format!("{name} must be set when VAUBAN_OCI_ENABLED is"))
}

/// The registry's references, as collection asks for them before it deletes.
struct RegistryReferences(PostgresReferencedBlobs);

impl BlobReferences for RegistryReferences {
    async fn holders(&self, digest: &Digest) -> Result<Vec<String>, BlobReferencesError> {
        let holders = self.0.holders(digest).await;
        holders.map_err(|error| BlobReferencesError(Box::new(error)))
    }
}

/// How many held manifests are looked at a time for what is attached to images.
const ATTACHED_PER_BATCH: usize = 500;

/// Reads the signatures and attestations held before Vauban read them on their push, against
/// the trusted root `maintain` checks signatures against.
async fn read_what_was_attached_before(
    durable: &DurableSettings,
    signatures: SigstoreSignatures,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = durable.pool().await?;
    let recording = ProvenanceRecording::new(
        StoredAttestations::new(
            Arc::new(durable.store.clone().store()?),
            PostgresPlacements::new(pool.clone()),
        ),
        PostgresProvenance::new(pool.clone()),
        signatures,
        PostgresPlacements::new(pool.clone()),
    );
    let read = read_attached_before(
        &PostgresPlacements::new(pool.clone()),
        &recording,
        &PostgresProvenance::new(pool),
        ATTACHED_PER_BATCH,
        OffsetDateTime::now_utc(),
    )
    .await?;
    println!("vauban maintain: read {read} manifests attached to images before");
    Ok(())
}

/// Raises the blob counts lower than what references them, before collection goes by them.
async fn raise_low_blob_counts(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let references = PostgresReferencedBlobs::new(durable.pool().await?);
    let raised = references.raise_low_counts().await?;
    println!("vauban maintain: corrected {} blob counts", raised.len());
    for digest in raised {
        println!("vauban maintain: {digest} was counted lower than it is referenced");
    }
    Ok(())
}

/// One garbage collection, once the counts it goes by are corrected: without that, none.
async fn collect_unreferenced_blobs(
    durable: &DurableSettings,
    grace: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    raise_low_blob_counts(durable).await?;
    maintain(durable, grace).await
}

/// Cancels the uploads left idle, then one garbage collection; any failure fails the run, so
/// the CronJob's failure pages.
async fn maintain(
    durable: &DurableSettings,
    grace: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = durable.pool().await?;
    let store = durable.store.clone().store()?;
    let sweep = expire_idle_uploads(&PostgresManifests::new(pool.clone()), &store).await?;
    println!(
        "vauban maintain: cancelled {} idle uploads",
        sweep.cancelled.len()
    );
    for (upload, reason) in &sweep.failures {
        eprintln!("vauban maintain: could not cancel the idle upload {upload}: {reason}");
    }
    let ledger = PostgresBlobLedger::new(pool.clone());
    let references = RegistryReferences(PostgresReferencedBlobs::new(pool));
    let collection = collect_garbage(&ledger, &references, &store, grace).await;
    println!(
        "vauban maintain: collected {} blobs",
        collection.collected.len()
    );
    if collection.failures.is_empty() && sweep.failures.is_empty() {
        return Ok(());
    }
    for (digest, reason) in &collection.failures {
        let blob = digest
            .as_ref()
            .map_or_else(|| "the candidates".to_owned(), ToString::to_string);
        eprintln!("vauban maintain: could not collect {blob}: {reason}");
    }
    Err(format!(
        "{} garbage collection steps and {} idle upload cancellations failed",
        collection.failures.len(),
        sweep.failures.len()
    )
    .into())
}

/// Expires what each repository's retention rules no longer keep; collection reclaims the bytes.
async fn apply_repository_retention(
    durable: &DurableSettings,
    audit: &AuditSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = durable.pool().await?;
    let audit_pool = PgPoolOptions::new()
        .connect(&audit.audit_database_url)
        .await?;
    let trail = AuditedTrail::new(
        LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
        PostgresAudit::new(audit_pool),
    );
    let expired = apply_retention(
        &PostgresRepositories::new(pool.clone()),
        &PostgresManifests::new(pool),
        &trail,
    )
    .await?;
    println!("vauban maintain: expired {} manifests", expired.len());
    Ok(())
}

/// How long the hourly counts of pulls are kept: longer than the overview reads.
const HOURLY_PULLS_KEPT: time::Duration = time::Duration::days(7);

/// How many held npm versions, and how many images, one maintain run ingests again, so a backlog
/// drains over runs.
const UNCOMPOSED_PER_RUN: usize = 500;

/// Ingests again the npm versions held whose tarball has no composition: those published before
/// composition read them, or acknowledged uncomposed by a worker of an earlier release.
async fn compose_uncomposed_package_versions(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = durable.pool().await?;
    let ingested = ingest_uncomposed_package_versions(
        &PostgresPackageVersions::new(pool.clone()),
        &PostgresCompositionRecords::new(pool),
        UNCOMPOSED_PER_RUN,
    )
    .await?;
    println!("vauban maintain: ingested {ingested} npm versions again for composition");
    Ok(())
}

/// Forgets the artifacts a remote Maven repository's upstream listed no version of, once that read
/// is older than the bound.
async fn forget_maven_artifacts_upstreams_lack(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let kept = PostgresRemoteMavenVersions::new(durable.pool().await?);
    let forgotten = forget_artifacts_upstreams_lack(&kept).await?;
    println!("vauban maintain: forgot {forgotten} Maven artifacts upstreams do not have");
    Ok(())
}

/// Ingests again the image manifests held that have no composition: those pushed before
/// composition read an image whatever its config declares.
async fn compose_uncomposed_images(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = durable.pool().await?;
    let ingested = ingest_uncomposed_images(
        &PostgresManifests::new(pool.clone()),
        &PostgresCompositionRecords::new(pool),
        UNCOMPOSED_PER_RUN,
    )
    .await?;
    println!("vauban maintain: ingested {ingested} images again for composition");
    Ok(())
}

/// Ingests again the Maven main archives held that have no composition: those deployed before
/// composition read a war, an ear or an aar.
async fn compose_uncomposed_maven_files(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = durable.pool().await?;
    let ingested = ingest_uncomposed_maven_files(
        &PostgresMavenFiles::new(pool.clone()),
        &PostgresCompositionRecords::new(pool),
        UNCOMPOSED_PER_RUN,
    )
    .await?;
    println!("vauban maintain: ingested {ingested} Maven releases again for composition");
    Ok(())
}

/// How many versions one transaction publishes what they are held as of.
const HELD_AS_PER_BATCH: u64 = 500;

/// Publishes, once, the package each npm version held is held as, so composition adds it to bytes
/// composed before their ingestion named it.
async fn publish_what_versions_are_held_as_once(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let versions = PostgresPackageVersions::new(durable.pool().await?);
    let published =
        publish_what_versions_are_held_as(&versions, HELD_AS_PER_BATCH, OffsetDateTime::now_utc())
            .await?;
    println!("vauban maintain: published what {published} npm versions are held as");
    Ok(())
}

/// How many refused signatures, or provenances, are read at a time to be checked again.
const SIGNATURES_PER_BATCH: usize = 500;

/// How many versions of the trusts kept are rewritten at a time.
const TRUSTS_PER_BATCH: usize = 500;

/// Rewrites the keys each trust kept before a declaration kept the public key alone.
async fn rewrite_trusted_keys_kept_before(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let kept = PostgresTrustPolicies::new(durable.pool().await?);
    let rewritten = rewrite_kept_keys(&kept, TRUSTS_PER_BATCH).await?;
    println!("vauban maintain: rewrote the keys of {rewritten} versions of a trust kept before");
    Ok(())
}

/// How many signatures made with a key are looked at a time.
const KEY_SIGNATURES_PER_BATCH: usize = 500;

/// Tells apart the bundles made with a key kept before as refused for another reason.
async fn tell_apart_key_bundles_kept_before(
    durable: &DurableSettings,
    signatures: &SigstoreSignatures,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = durable.pool().await?;
    let store = Arc::new(durable.store.clone().store()?);
    let documents = StoredAttestations::new(store, PostgresPlacements::new(pool.clone()));
    let records = PostgresProvenance::new(pool);
    let now = OffsetDateTime::now_utc();
    let run = tell_apart_key_bundles(
        &records,
        &documents,
        signatures,
        KEY_SIGNATURES_PER_BATCH,
        now,
    )
    .await?;
    println!(
        "vauban maintain: told apart {} bundles made with a key kept before; {} the store could not serve left to the next run",
        run.told_apart, run.left
    );
    Ok(())
}

/// Checks every signature made with a key against each key in force it was not checked against.
async fn check_key_signatures_left(
    durable: &DurableSettings,
    signatures: &SigstoreSignatures,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = durable.pool().await?;
    let store = Arc::new(durable.store.clone().store()?);
    let documents = StoredAttestations::new(store, PostgresPlacements::new(pool.clone()));
    let records = PostgresProvenance::new(pool);
    let swept =
        check_unchecked_with_keys(&records, &documents, signatures, KEY_SIGNATURES_PER_BATCH)
            .await?;
    println!(
        "vauban maintain: checked {} signatures made with a key against the keys in force; {} left to the next run",
        swept.checked, swept.failed
    );
    Ok(())
}

/// Checks again the signatures and provenances refused by a trusted root that did not know their
/// log or authority.
async fn check_unknown_signatures_again(
    durable: &DurableSettings,
    signatures: &SigstoreSignatures,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = durable.pool().await?;
    let store = Arc::new(durable.store.clone().store()?);
    let documents = StoredAttestations::new(store, PostgresPlacements::new(pool.clone()));
    let records = PostgresProvenance::new(pool);
    let changed =
        check_signatures_again(&records, &documents, signatures, SIGNATURES_PER_BATCH).await?;
    println!("vauban maintain: judged {changed} signatures anew under this trusted root");
    let changed =
        check_provenances_again(&records, &documents, signatures, SIGNATURES_PER_BATCH).await?;
    println!("vauban maintain: judged {changed} provenances anew under this trusted root");
    Ok(())
}

/// Forgets the hourly counts of unevaluated pulls older than [`HOURLY_PULLS_KEPT`].
async fn forget_old_unevaluated_pulls(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    PostgresUnevaluatedPulls::new(durable.pool().await?)
        .forget_before(OffsetDateTime::now_utc() - HOURLY_PULLS_KEPT)
        .await?;
    Ok(())
}

/// Forgets the hourly counts of pulls refused as unavailable older than [`HOURLY_PULLS_KEPT`].
async fn forget_old_unavailable_pulls(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    PostgresUnavailablePulls::new(durable.pool().await?)
        .forget_before(OffsetDateTime::now_utc() - HOURLY_PULLS_KEPT)
        .await?;
    Ok(())
}

/// How long the read cache's hourly signals are kept: longer than the settings read.
const READ_CACHE_SIGNALS_KEPT: time::Duration = time::Duration::days(7);

/// Forgets the read cache's hourly signals older than [`READ_CACHE_SIGNALS_KEPT`].
async fn forget_old_read_cache_signals(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    PostgresCacheSignals::new(durable.pool().await?)
        .forget_before(OffsetDateTime::now_utc() - READ_CACHE_SIGNALS_KEPT)
        .await?;
    Ok(())
}

/// How long when a remote repository first fetched an image is kept once the image is removed.
const REMOVED_FETCHES_KEPT: time::Duration = time::Duration::days(365);

/// Forgets when images removed more than [`REMOVED_FETCHES_KEPT`] ago were first fetched.
async fn forget_old_removed_fetches(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    PostgresManifests::new(durable.pool().await?)
        .forget_removed_before(OffsetDateTime::now_utc() - REMOVED_FETCHES_KEPT)
        .await?;
    Ok(())
}

/// How long a draft policy's preview is kept: longer than anyone reads one.
const POLICY_PREVIEWS_KEPT: time::Duration = time::Duration::days(1);

/// Forgets the previews of draft policies started more than [`POLICY_PREVIEWS_KEPT`] ago.
async fn forget_old_policy_previews(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    PostgresPolicyPreviews::new(durable.pool().await?)
        .forget_started_before(OffsetDateTime::now_utc() - POLICY_PREVIEWS_KEPT)
        .await?;
    Ok(())
}

/// Takes out the waivers past their expiry, each audited as expired, and names those about to
/// expire.
async fn lapse_expired_waivers(
    durable: &DurableSettings,
    audit: &AuditSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = durable.pool().await?;
    let audit_pool = PgPoolOptions::new()
        .connect(&audit.audit_database_url)
        .await?;
    let (waivers, now) = (
        PostgresWaivers::new(pool.clone()),
        OffsetDateTime::now_utc(),
    );
    let lapsed = lapse_waivers(
        &LocalAuthorisation::new(PostgresGrants::new(pool)),
        &PostgresAudit::new(audit_pool),
        &waivers,
        now,
    )
    .await?;
    println!("vauban maintain: lapsed {} expired waivers", lapsed.len());
    for waiver in expiring_waivers(&waivers, now).await? {
        println!(
            "vauban maintain: waiver {} on {} expires at {}",
            waiver.id, waiver.advisory, waiver.expires_at
        );
    }
    Ok(())
}

/// Removes the verdicts that can no longer be current.
async fn remove_verdicts_superseded(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let verdicts = PostgresSupersededVerdicts::new(durable.pool().await?);
    let removed = remove_superseded_verdicts(&verdicts, OffsetDateTime::now_utc()).await?;
    println!("vauban maintain: removed {removed} superseded verdicts");
    Ok(())
}

/// Purges the sessions past their lifetime, the sign-ins left pending past theirs, and the
/// sign-in attempts no policy counts any more.
async fn tidy_sign_in(
    durable: &DurableSettings,
    lifetime: &LifetimeSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = durable.pool().await?;
    let closed =
        close_ended_sessions(&PostgresSessions::new(pool.clone()), lifetime.lifetime()).await?;
    let unfinished =
        close_ended_pending_sessions(&PostgresPendingSessions::new(pool.clone())).await?;
    let unanswered =
        close_ended_passkey_ceremonies(&PostgresPasskeyCeremonies::new(pool.clone())).await?;
    let unreturned =
        close_ended_provider_sign_ins(&PostgresProviderSignIns::new(pool.clone())).await?;
    let forgotten = forget_quiet_attempts(&PostgresSignInThrottle::new(pool.clone())).await?;
    let expired = forget_expired_invitations(&PostgresInvitations::new(pool.clone())).await?;
    let unused = forget_expired_reset_links(&PostgresPasswordResets::new(pool.clone())).await?;
    let unreviewed = forget_expired_sign_up_requests(&PostgresSignUps::new(pool)).await?;
    println!(
        "vauban maintain: closed {closed} ended sessions, {unfinished} unfinished sign-ins and \
         {unanswered} unanswered passkey ceremonies and {unreturned} provider sign-ins never \
         returned from, forgot {forgotten} quiet sign-in keys, {expired} expired invitations, \
         {unused} expired reset links and {unreviewed} unreviewed sign-up requests"
    );
    Ok(())
}

/// Scores the advisories kept before they were scored, once asked, as the migration role, which
/// alone may ask for the findings to be rebuilt with their scores.
async fn score_advisories_when_asked(
    audit: &AuditSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let migration = PgPoolOptions::new()
        .max_connections(1)
        .connect(&audit.migration_database_url)
        .await?;
    let scored = score_advisories_kept_before(&PostgresAdvisoryScoring::new(migration)).await?;
    println!("vauban maintain: scored {scored} advisories kept before");
    Ok(())
}

/// Answers a requested rebuild of the findings, as the migration role, which alone may swap a
/// table in.
async fn rebuild_findings_when_asked(
    durable: &DurableSettings,
    audit: &AuditSettings,
    database_storage: Option<NonZeroU64>,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = durable.pool().await?;
    let migration = PgPoolOptions::new()
        .max_connections(2)
        .connect(&audit.migration_database_url)
        .await?;
    let rebuilt = rebuild_findings(
        &PostgresFindingsRebuilds::new(migration.clone()),
        &PostgresAdvisoryRanges::new(pool.clone()),
        &PostgresCompositionRecords::new(pool.clone()),
        &PostgresMatchingTurns::new(pool),
        &rebuild_room::DeclaredStorage::new(migration, database_storage),
    )
    .await?;
    if let Some(rebuilt) = rebuilt {
        for phase in &rebuilt.phases {
            println!(
                "vauban maintain: findings rebuild {} in {:?}",
                phase.name, phase.took
            );
        }
        println!(
            "vauban maintain: findings rebuilt, {} found",
            rebuilt.findings
        );
    }
    Ok(())
}

/// Brings every configured advisory feed up to date, as one advisory set.
async fn sync_advisory_feeds(
    durable: &DurableSettings,
    settings: &AdvisorySettings,
) -> Result<(), Box<dyn std::error::Error>> {
    if settings.advisory_feeds.is_empty() {
        return Ok(());
    }
    let mirror = settings
        .advisory_mirror
        .as_deref()
        .ok_or("VAUBAN_ADVISORY_MIRROR must be set when VAUBAN_ADVISORY_FEEDS is")?;
    if let Some(source) = &settings.advisory_source {
        OsvDownload::new(source.clone())
            .into_bundle(&settings.advisory_feeds, mirror)
            .await?;
    }
    let pool = durable.pool().await?;
    let sets = PostgresAdvisorySets::new(pool.clone());
    let report = sync_advisories(
        &sets,
        &sets,
        &MirrorBundle::new(mirror),
        &settings.advisory_feeds,
        UnlistingLimit::new(settings.advisory_unlisted_percent),
        OffsetDateTime::now_utc(),
    )
    .await?;
    println!(
        "vauban maintain: advisory set {} current, {} records were not OSV",
        report.advisory_set, report.rejected
    );
    let rematched = rematch_advisories(
        &sets,
        &PostgresCompositionRecords::new(pool.clone()),
        &PostgresFindings::new(pool.clone()),
        &PostgresMatchingTurns::new(pool.clone()),
        ADVISORIES_PER_PAGE,
    )
    .await?;
    let mut touched = Vec::new();
    for set in rematched {
        println!(
            "vauban maintain: advisory set {} matched, findings changed for {} artefacts",
            set.advisory_set,
            set.touched.len()
        );
        touched.extend(set.touched);
    }
    reevaluate_released_artefacts(pool, durable.manifests(), &touched).await
}

/// Judges at once the released artefacts among `touched`, keeping those that became
/// non-compliant.
async fn reevaluate_released_artefacts(
    pool: PgPool,
    manifests: InstalledManifests,
    touched: &[String],
) -> Result<(), Box<dyn std::error::Error>> {
    let reevaluated = released_reevaluation(
        pool.clone(),
        manifests,
        PostgresUnjudgedArtefacts::new(pool),
    )
    .reevaluate_released_among(touched, OffsetDateTime::now_utc())
    .await?;
    println!(
        "vauban maintain: {} released artefacts judged, {} could not be judged",
        reevaluated.judged, reevaluated.unjudged
    );
    Ok(())
}

/// Leaves to `work` the held artefacts whose verdicts have ended, once the feeds are up to date.
async fn judge_expired_verdicts_again(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = durable.pool().await?;
    let expired = judge_expired_again(
        &PostgresExpiredVerdicts::new(pool.clone(), POLICY),
        &PostgresPolicies::new(pool.clone()),
        &PostgresAdvisorySets::new(pool.clone()),
        &PostgresUnjudgedArtefacts::new(pool),
        OffsetDateTime::now_utc(),
    )
    .await?;
    println!("vauban maintain: {expired} artefacts whose verdicts ended are judged again");
    Ok(())
}

/// Reseals every TOTP secret under the newest key, so an older key can leave the ring.
async fn reseal_totp(
    durable: &DurableSettings,
    totp: &TotpSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let keyring = totp.keyring()?;
    let factors = PostgresTotpFactors::new(durable.pool().await?);
    let resealing = reseal_totp_factors(&factors, &keyring).await?;
    println!(
        "vauban maintain: resealed {} TOTP secrets under the newest key",
        resealing.resealed
    );
    if resealing.unopened > 0 {
        eprintln!(
            "vauban maintain: {} TOTP secrets are sealed under a key no longer on the ring",
            resealing.unopened
        );
    }
    Ok(())
}

async fn keep_audit_partitions(settings: &AuditSettings) -> Result<(), Box<dyn std::error::Error>> {
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&settings.migration_database_url)
        .await?;
    let partitions = AuditPartitions::new(pool);
    partitions.prepare(AUDIT_MONTHS_AHEAD).await?;
    if let Some(months) = settings.audit_retention_months {
        let dropped = partitions.drop_older_than(i32::from(months)).await?;
        println!("vauban maintain: dropped {dropped} audit partitions past retention");
    }
    Ok(())
}

async fn migrate(
    database_url: &str,
    store: StoreSettings,
    database_storage_bytes: Option<NonZeroU64>,
    patience: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(database_url)
        .await?;
    let mut connection = pool.acquire().await?;
    let mut gaps = database_gaps(
        &mut connection,
        REQUIRED_ROLES,
        database_storage_bytes.map(NonZeroU64::get),
    )
    .await?;
    gaps.extend(store_gap(store).await);
    if !gaps.is_empty() {
        eprint!("vauban migrate: {}", Unmet(gaps));
        return Err("the install's prerequisites are not met; nothing was migrated".into());
    }

    migration_runs::wait_for_the_others(&mut connection).await?;
    let clearing = migration_runs::clearing_unfinished_indexes(&mut connection).await?;
    if !clearing.is_empty() {
        return Err(format!(
            "an index was left unfinished, so nothing was migrated; as vauban_migration, run \
             `{}`, then migrate again",
            clearing.join("; ")
        )
        .into());
    }
    let before = migration_timings::applied_versions(&mut connection).await?;
    let started = Instant::now();
    let migrations = sqlx::migrate!("../../migrations");
    migration_runs::migrate(&mut connection, &migrations, &before, patience)
        .await
        .map_err(|error| error.to_string())?;
    let applied = migration_timings::applied_since(&mut connection, &before).await?;
    for line in migration_timings::report(&applied, started.elapsed()) {
        println!("{line}");
    }

    Ok(())
}

/// The durable store's gap, when one is named: a setting left unset, the bucket, or the endpoint.
async fn store_gap(store: StoreSettings) -> Option<Gap> {
    if !store.is_named() {
        return None;
    }
    let bucket = store.s3_bucket.clone().unwrap_or_default();
    let reached = match store.store() {
        Ok(store) => store.reach().await,
        Err(unset) => {
            return Some(Gap {
                prerequisite: "the durable store's settings".to_owned(),
                remedy: unset,
            });
        }
    };
    match reached {
        Ok(()) => None,
        Err(Unreachable::BucketMissing) => Some(Gap {
            prerequisite: format!("the durable store's bucket {bucket}"),
            remedy: format!("create {bucket}, or name an existing bucket in VAUBAN_S3_BUCKET"),
        }),
        Err(Unreachable::Unavailable(reason)) => Some(Gap {
            prerequisite: "a reachable durable store".to_owned(),
            remedy: reason.to_string(),
        }),
    }
}

fn dump_openapi() -> Result<(), Box<dyn std::error::Error>> {
    println!(
        "{}",
        vauban_api::openapi(contexts_openapi()).to_pretty_json()?
    );
    Ok(())
}

/// What the contexts answer under `/api`, as their documents describe it.
fn contexts_openapi() -> utoipa::openapi::OpenApi {
    vauban_openapi::fold([
        session::openapi(),
        composition_http::openapi(),
        policy_http::openapi(),
        provenance_http::openapi(),
        intel_http::openapi(),
        storage_http::openapi(),
        oci::openapi(),
        repositories_openapi(),
        oci::repository_enforcement_openapi(),
        oci::artefacts_openapi(),
        oci::promotion_preview_openapi(),
    ])
    .expect("no two contexts define a schema differently or declare the same operation id")
}

/// Which artefacts contain a component, answered to a signed-in caller as far as it may read.
fn lineage(pool: PgPool, lifetime: SessionLifetime) -> Router {
    composition_http::lineage_router(LineageApi::new(
        PostgresLineage::new(pool.clone()),
        PostgresArtefactHoldings::new(pool.clone()),
        AuthorisedReading::new(CachedAuthorisation::new(
            LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
            DEFAULT_LIFETIME,
        )),
        SessionCaller::new(PostgresSessions::new(pool), lifetime),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local(name: &str) -> Repository {
        Repository::local(name.parse().expect("a repository name"), Ecosystem::Oci)
    }

    fn remote(name: &str) -> Repository {
        let upstream = "registry-1.docker.io".parse().expect("an upstream");
        Repository::remote(
            name.parse().expect("a repository name"),
            Ecosystem::Oci,
            upstream,
        )
    }

    #[test]
    fn names_a_virtual_repository_s_members_as_a_pull_resolves_through_them_each_under_its_authority()
     {
        let (hub, team) = (remote("dockerhub"), local("team"));
        let docker = Repository::virtual_over(
            "docker".parse().expect("a repository name"),
            Ecosystem::Oci,
            vec![hub.name().clone(), team.name().clone()],
        );
        let listed = vec![docker.clone(), hub.clone(), team.clone()];

        let members: Vec<_> = members_of(&listed, &docker)
            .into_iter()
            .map(|member| (member.name, member.authority, member.authority_name))
            .collect();

        assert_eq!(
            members,
            [
                ("team".to_owned(), team.id().as_uuid(), "team".to_owned()),
                (
                    "dockerhub".to_owned(),
                    hub.id().as_uuid(),
                    "dockerhub".to_owned()
                ),
            ]
        );
    }
}
