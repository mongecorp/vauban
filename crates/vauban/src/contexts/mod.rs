//! What each context is wired with: its settings, its screens' routes, what it reacts to and its
//! upkeep, one module per context.

use sqlx::PgPool;
use vauban_identity::application::LocalAuthorisation;
use vauban_identity::domain::SessionLifetime;
use vauban_identity::infrastructure::audit::{PostgresAudit, PostgresAuditRecords};
use vauban_identity::infrastructure::decision_cache::{CachedAuthorisation, DEFAULT_LIFETIME};
use vauban_identity::infrastructure::http::SessionCaller;
use vauban_identity::infrastructure::postgres::{PostgresGrants, PostgresSessions};
use vauban_registry::application::ReadablePlacements;
use vauban_registry::infrastructure::authorised_reading::AuthorisedReading as RegistryReading;
use vauban_registry::infrastructure::postgres::{PostgresPlacements, PostgresRepositories};

use crate::contexts::registry::directory::DeclaredRepositories;
use crate::contexts::storage::InstalledManifests;

pub mod composition;
pub mod ecosystem;
pub mod identity;
pub mod intel;
pub mod policy;
pub mod provenance;
pub mod registry;
pub mod storage;

/// Who may do what, as the grants say, remembered for a moment.
pub type Authorising = CachedAuthorisation<LocalAuthorisation<PostgresGrants>>;

pub fn authorising(pool: &PgPool) -> Authorising {
    CachedAuthorisation::new(
        LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
        DEFAULT_LIFETIME,
    )
}

/// What the screens' APIs are answered from, and who calls them.
pub struct Screens {
    pub pool: PgPool,
    /// Where the screens that only read are answered from: a read there is stopped once too long.
    pub reads: PgPool,
    pub manifests: InstalledManifests,
    pub lifetime: SessionLifetime,
    pub audit: PostgresAudit,
    pub audit_records: PostgresAuditRecords,
}

impl Screens {
    pub fn authorisation(&self) -> Authorising {
        authorising(&self.pool)
    }

    pub fn caller(&self) -> SessionCaller<PostgresSessions> {
        SessionCaller::new(PostgresSessions::new(self.pool.clone()), self.lifetime)
    }

    pub fn reading(&self) -> RegistryReading<Authorising> {
        RegistryReading::new(self.authorisation())
    }

    pub fn placements(
        &self,
    ) -> ReadablePlacements<PostgresPlacements, PostgresRepositories, RegistryReading<Authorising>>
    {
        self.placements_through(&self.pool)
    }

    pub fn placements_through(
        &self,
        pool: &PgPool,
    ) -> ReadablePlacements<PostgresPlacements, PostgresRepositories, RegistryReading<Authorising>>
    {
        ReadablePlacements::new(
            PostgresPlacements::new(pool.clone()),
            PostgresRepositories::new(pool.clone()),
            self.reading(),
        )
    }

    pub fn directory(&self) -> DeclaredRepositories {
        DeclaredRepositories(PostgresRepositories::new(self.pool.clone()))
    }
}
