//! The per-replica read cache in front of the durable store: never a failure source (VFR-30).

mod disk_store;
mod flights;

use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use tokio::fs::File;
use tokio::io::AsyncRead;

use self::disk_store::{DiskStore, FillError};
use self::flights::{Flight, Flights, landed};
use crate::contract::Digest;
use crate::contract::{
    Blob, BlobStore, BlobStoreError, BlobUploads, Stored, UploadError, UploadId,
};

/// Consecutive cache failures after which the cache is disabled until restart.
const FAILURES_BEFORE_DISABLING: u32 = 5;

#[derive(Debug, Clone)]
pub struct ReadCacheSettings {
    pub directory: PathBuf,
    /// Bytes claimed at startup; zero runs without a cache.
    pub size: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum ReadCacheError {
    #[error(
        "the read cache volume at {directory} cannot hold the configured {size} bytes: short by {shortfall} bytes"
    )]
    VolumeTooSmall {
        directory: PathBuf,
        size: u64,
        shortfall: u64,
    },
    #[error("the read cache directory {directory} cannot be prepared: {source}")]
    Unprepared {
        directory: PathBuf,
        source: io::Error,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadCacheStatistics {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub bypasses: u64,
    pub is_disabled: bool,
}

pub struct ReadCache<D> {
    durable: D,
    disk: Option<DiskStore>,
    flights: Flights,
    consecutive_failures: AtomicU32,
    hits: AtomicU64,
    misses: AtomicU64,
    bypasses: AtomicU64,
}

enum Lookup {
    Hit(Blob),
    Vanished(io::Error),
    Miss,
}

impl<D: BlobStore> ReadCache<D> {
    pub async fn open(durable: D, settings: ReadCacheSettings) -> Result<Self, ReadCacheError> {
        let disk = match settings.size {
            0 => None,
            size => Some(DiskStore::open(&settings.directory, size)?),
        };
        Ok(Self {
            durable,
            disk,
            flights: Flights::default(),
            consecutive_failures: AtomicU32::default(),
            hits: AtomicU64::default(),
            misses: AtomicU64::default(),
            bypasses: AtomicU64::default(),
        })
    }

    pub fn statistics(&self) -> ReadCacheStatistics {
        ReadCacheStatistics {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions: self.disk.as_ref().map_or(0, DiskStore::evictions),
            bypasses: self.bypasses.load(Ordering::Relaxed),
            is_disabled: self.is_disabled(),
        }
    }

    fn is_disabled(&self) -> bool {
        self.consecutive_failures.load(Ordering::Relaxed) >= FAILURES_BEFORE_DISABLING
    }

    async fn get_through(
        &self,
        disk: &DiskStore,
        digest: &Digest,
    ) -> Result<Option<Blob>, BlobStoreError> {
        match Self::look_up(disk, digest).await {
            Lookup::Hit(blob) => return Ok(Some(self.hit(blob))),
            Lookup::Vanished(cause) => return self.bypass(digest, cause).await,
            Lookup::Miss => self.misses.fetch_add(1, Ordering::Relaxed),
        };
        match self.flights.join(digest) {
            Flight::Leading(_leading) => self.fill(disk, digest).await,
            Flight::Following(landing) => {
                landed(landing).await;
                match Self::look_up(disk, digest).await {
                    Lookup::Hit(blob) => Ok(Some(self.hit(blob))),
                    _ => self.durable.get(digest).await,
                }
            }
        }
    }

    async fn look_up(disk: &DiskStore, digest: &Digest) -> Lookup {
        let Some((path, size)) = disk.entry(digest) else {
            return Lookup::Miss;
        };
        match File::open(path).await {
            Ok(file) => Lookup::Hit(Blob {
                size,
                content: Box::pin(file),
            }),
            Err(cause) => {
                disk.discard(digest);
                Lookup::Vanished(cause)
            }
        }
    }

    async fn fill(
        &self,
        disk: &DiskStore,
        digest: &Digest,
    ) -> Result<Option<Blob>, BlobStoreError> {
        let Some(mut blob) = self.durable.get(digest).await? else {
            return Ok(None);
        };
        let reservation = match disk.reserve(blob.size) {
            Ok(Some(reservation)) => reservation,
            Ok(None) => return Ok(Some(blob)),
            Err(cause) => {
                self.record_failure(&cause);
                return Ok(Some(blob));
            }
        };
        match disk.fill(digest, &reservation, &mut blob.content).await {
            Ok(path) => {
                disk.commit(digest, reservation);
                self.consecutive_failures.store(0, Ordering::Relaxed);
                self.serve_filled(path, blob.size, digest).await
            }
            Err(FillError::Durable(error)) => {
                disk.release(reservation);
                Err(error)
            }
            Err(FillError::Cache(cause)) => {
                disk.release(reservation);
                self.bypass(digest, cause).await
            }
        }
    }

    async fn serve_filled(
        &self,
        path: PathBuf,
        size: u64,
        digest: &Digest,
    ) -> Result<Option<Blob>, BlobStoreError> {
        match File::open(path).await {
            Ok(file) => Ok(Some(Blob {
                size,
                content: Box::pin(file),
            })),
            Err(cause) => self.bypass(digest, cause).await,
        }
    }

    fn hit(&self, blob: Blob) -> Blob {
        self.hits.fetch_add(1, Ordering::Relaxed);
        blob
    }

    /// Serves from the durable store after a cache error, counting it towards disabling the cache.
    async fn bypass(
        &self,
        digest: &Digest,
        cause: io::Error,
    ) -> Result<Option<Blob>, BlobStoreError> {
        self.record_failure(&cause);
        self.durable.get(digest).await
    }

    fn record_failure(&self, cause: &io::Error) {
        tracing::warn!(%cause, "read cache bypassed");
        self.bypasses.fetch_add(1, Ordering::Relaxed);
        self.consecutive_failures.fetch_add(1, Ordering::Relaxed);
    }
}

impl<D: BlobStore> BlobStore for ReadCache<D> {
    async fn put(
        &self,
        digest: &Digest,
        content: impl AsyncRead + Unpin + Send,
    ) -> Result<Stored, BlobStoreError> {
        self.durable.put(digest, content).await
    }

    async fn get(&self, digest: &Digest) -> Result<Option<Blob>, BlobStoreError> {
        let Some(disk) = &self.disk else {
            return self.durable.get(digest).await;
        };
        if self.is_disabled() {
            self.bypasses.fetch_add(1, Ordering::Relaxed);
            return self.durable.get(digest).await;
        }
        self.get_through(disk, digest).await
    }

    async fn exists(&self, digest: &Digest) -> Result<bool, BlobStoreError> {
        self.durable.exists(digest).await
    }

    async fn delete(&self, digest: &Digest) -> Result<(), BlobStoreError> {
        self.durable.delete(digest).await?;
        if let Some(disk) = &self.disk {
            disk.discard(digest);
        }
        Ok(())
    }
}

/// Uploads go straight to the durable store: the cache only ever holds what is already durable.
impl<D: BlobStore + BlobUploads> BlobUploads for ReadCache<D> {
    async fn start(&self) -> Result<UploadId, UploadError> {
        self.durable.start().await
    }

    async fn append(
        &self,
        upload: UploadId,
        offset: u64,
        content: impl AsyncRead + Unpin + Send,
    ) -> Result<u64, UploadError> {
        self.durable.append(upload, offset, content).await
    }

    async fn received(&self, upload: UploadId) -> Result<u64, UploadError> {
        self.durable.received(upload).await
    }

    async fn finish(&self, upload: UploadId, digest: &Digest) -> Result<Stored, UploadError> {
        self.durable.finish(upload, digest).await
    }

    async fn cancel(&self, upload: UploadId) -> Result<(), UploadError> {
        self.durable.cancel(upload).await
    }
}
