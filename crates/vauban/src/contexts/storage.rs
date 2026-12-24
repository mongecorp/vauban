//! Where custody lives, and the storage context's screens and upkeep.

use std::num::NonZeroU64;
use std::sync::Arc;

use axum::Router;
use sqlx::PgPool;
use time::OffsetDateTime;
use vauban_composition::application::port::{ImageManifests, ManifestError, SuppliedDocument};
use vauban_composition::contract::{ReadModelError, SuppliedSbomSubjects};
use vauban_composition::infrastructure::StoredImageManifests;
use vauban_long_reads::{READ_LIMIT, stopping_reads_after};
use vauban_registry::application::port::{JsonDocumentError, JsonDocuments, ReadThrough};
use vauban_registry::infrastructure::StoredJsonDocuments;
use vauban_registry::infrastructure::postgres::PostgresRepositories;
use vauban_storage::application::port::CacheSignalLog;
use vauban_storage::contract::Digest;
use vauban_storage::infrastructure::custody::Custody;
use vauban_storage::infrastructure::s3::{S3BlobStore, S3Settings};
use vauban_storage::infrastructure::{
    AuthorisedAdministration as StorageAdministration, PostgresCacheSignals, http as storage_http,
};

use crate::contexts::Screens;
use crate::contexts::registry::required;
use crate::{database_pool, outbound};

/// Where custody lives: the database that counts references, and the S3 durable store.
#[derive(clap::Args)]
pub struct DurableSettings {
    #[arg(long, env = "DATABASE_URL")]
    pub database_url: Option<String>,
    #[command(flatten)]
    pub store: StoreSettings,
}

/// The S3 durable store.
#[derive(Clone, clap::Args)]
pub struct StoreSettings {
    #[arg(long, env = "VAUBAN_S3_ENDPOINT")]
    s3_endpoint: Option<String>,
    #[arg(long, env = "VAUBAN_S3_REGION")]
    s3_region: Option<String>,
    #[arg(long, env = "VAUBAN_S3_BUCKET")]
    pub s3_bucket: Option<String>,
    #[arg(long, env = "VAUBAN_S3_ACCESS_KEY_ID")]
    s3_access_key_id: Option<String>,
    #[arg(long, env = "VAUBAN_S3_SECRET_ACCESS_KEY", hide_env_values = true)]
    s3_secret_access_key: Option<String>,
}

#[derive(clap::Args)]
pub struct DatabaseStorage {
    /// Bytes the PostgreSQL volume holds, as its operator declares them: checked for room for
    /// a second `finding` table. Unset, no room is checked.
    #[arg(
        long,
        env = "VAUBAN_DATABASE_STORAGE_BYTES",
        value_name = "VAUBAN_DATABASE_STORAGE_BYTES"
    )]
    pub database_storage_bytes: Option<NonZeroU64>,
}

impl DurableSettings {
    pub async fn pool(&self) -> Result<PgPool, Box<dyn std::error::Error>> {
        let database_url = required(self.database_url.clone(), "DATABASE_URL")?;
        Ok(database_pool::database_pool()
            .connect(&database_url)
            .await?)
    }

    /// A pool of at most `connections`, whose reads take the time they need.
    pub async fn pool_of(&self, connections: u32) -> Result<PgPool, Box<dyn std::error::Error>> {
        let database_url = required(self.database_url.clone(), "DATABASE_URL")?;
        let options = database_pool::database_pool().max_connections(connections);
        Ok(options.connect(&database_url).await?)
    }

    /// A pool of at most `connections`, whose reads stop at [`READ_LIMIT`].
    pub async fn reading_pool_of(
        &self,
        connections: u32,
    ) -> Result<PgPool, Box<dyn std::error::Error>> {
        let database_url = required(self.database_url.clone(), "DATABASE_URL")?;
        let options = database_pool::database_pool().max_connections(connections);
        let options = stopping_reads_after(READ_LIMIT, options);
        Ok(options.connect(&database_url).await?)
    }

    pub fn store(self) -> Result<S3BlobStore, String> {
        self.store.store()
    }

    pub fn manifests(&self) -> InstalledManifests {
        let store = self.store.clone().store().map(Arc::new);
        InstalledManifests(store.map_err(Arc::from))
    }
}

impl StoreSettings {
    pub fn is_named(&self) -> bool {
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

    pub fn store(self) -> Result<S3BlobStore, String> {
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

fn store_setting(value: Option<String>, name: &str) -> Result<String, String> {
    value.ok_or_else(|| format!("{name} must be set with the rest of the durable store"))
}

/// The manifests in the durable store; on an install without one, why none can be read.
#[derive(Clone)]
pub struct InstalledManifests(Result<Arc<S3BlobStore>, Arc<str>>);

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

    async fn is_supplied_sbom(
        &self,
        digest: &Digest,
        media_type: &str,
    ) -> Result<bool, ManifestError> {
        self.stored()?.is_supplied_sbom(digest, media_type).await
    }

    async fn supplied_document(&self, digest: &Digest) -> Result<Vec<u8>, ManifestError> {
        self.stored()?.supplied_document(digest).await
    }
}

impl SuppliedSbomSubjects for InstalledManifests {
    async fn subject_of(&self, manifest: &Digest) -> Result<Option<Digest>, ReadModelError> {
        let stored = self
            .stored()
            .map_err(|error| ReadModelError(Box::new(error)))?;
        stored.subject_of(manifest).await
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

/// The S3 durable store, with every blob it holds recorded for reference counting.
pub type DurableStore = Custody<S3BlobStore>;

pub fn screens(screens: &Screens) -> Router {
    let pool = &screens.pool;
    storage_http::outbound_destinations_router(
        outbound::InstallDestinations::new(PostgresRepositories::new(pool.clone())),
        screens.caller(),
        StorageAdministration::new(screens.authorisation()),
    )
    .merge(storage_http::cache_signals_router(
        PostgresCacheSignals::new(pool.clone()),
        screens.caller(),
        StorageAdministration::new(screens.authorisation()),
    ))
}

/// How long the read cache's hourly signals are kept: longer than the settings read.
const READ_CACHE_SIGNALS_KEPT: time::Duration = time::Duration::days(7);

/// Forgets the read cache's hourly signals older than [`READ_CACHE_SIGNALS_KEPT`].
pub async fn forget_old_read_cache_signals(
    durable: &DurableSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    PostgresCacheSignals::new(durable.pool().await?)
        .forget_before(OffsetDateTime::now_utc() - READ_CACHE_SIGNALS_KEPT)
        .await?;
    Ok(())
}
