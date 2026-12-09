//! The per-replica read cache in front of the durable store: never a failure source.

mod disk_store;
mod flights;
mod memory_tier;

use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncReadExt};
use vauban_telemetry::{Kind, Sample};

use self::disk_store::{DiskStore, FillError};
use self::flights::{Flight, Flights, landed};
use self::memory_tier::MemoryTier;
use crate::contract::Digest;
use crate::contract::{
    Blob, BlobStore, BlobStoreError, BlobUploads, Stored, UploadError, UploadId,
};
use crate::domain::ContentVerifier;

/// An entry may take at most this fraction of a tier, so one large pull cannot flush it.
const ADMISSION_SHARE: u64 = 8;

/// Consecutive cache failures after which the cache is disabled until restart.
const FAILURES_BEFORE_DISABLING: u32 = 5;

#[derive(Debug, Clone)]
pub struct ReadCacheSettings {
    pub directory: PathBuf,
    /// Bytes of memory for small entries, manifests in practice; zero runs without the tier.
    pub memory_size: u64,
    /// Bytes of disk claimed at startup; zero runs without the tier.
    pub disk_size: u64,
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
    /// The bytes its tiers hold together.
    pub held_bytes: u64,
}

impl ReadCacheStatistics {
    /// The signals worth watching, and the bytes held: exported, never alertable, since a full
    /// cache is a healthy cache.
    pub fn samples(&self) -> Vec<Sample> {
        let counter = |name, help, value: u64| Sample {
            name,
            help,
            kind: Kind::Counter,
            value: value as f64,
            labels: Vec::new(),
        };
        vec![
            counter(
                "vauban_read_cache_hits_total",
                "Reads served from the read cache.",
                self.hits,
            ),
            counter(
                "vauban_read_cache_misses_total",
                "Reads the read cache did not hold.",
                self.misses,
            ),
            counter(
                "vauban_read_cache_evictions_total",
                "Entries evicted to admit others.",
                self.evictions,
            ),
            counter(
                "vauban_read_cache_bypasses_total",
                "Reads served around a read-cache error.",
                self.bypasses,
            ),
            Sample {
                name: "vauban_read_cache_disabled",
                help: "1 when repeated failures disabled the read cache until restart.",
                kind: Kind::Gauge,
                value: f64::from(u8::from(self.is_disabled)),
                labels: Vec::new(),
            },
            Sample {
                name: "vauban_read_cache_size_bytes",
                help: "Bytes the read cache holds; full is its steady state.",
                kind: Kind::Gauge,
                value: self.held_bytes as f64,
                labels: Vec::new(),
            },
        ]
    }
}

pub struct ReadCache<D> {
    durable: D,
    memory: Option<MemoryTier>,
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
        let disk = match settings.disk_size {
            0 => None,
            size => Some(DiskStore::open(&settings.directory, size)?),
        };
        let memory = (settings.memory_size > 0).then(|| MemoryTier::new(settings.memory_size));
        Ok(Self {
            durable,
            memory,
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
            evictions: self.disk.as_ref().map_or(0, DiskStore::evictions)
                + self.memory.as_ref().map_or(0, MemoryTier::evictions),
            bypasses: self.bypasses.load(Ordering::Relaxed),
            is_disabled: self.is_disabled(),
            held_bytes: self.disk.as_ref().map_or(0, DiskStore::held)
                + self.memory.as_ref().map_or(0, MemoryTier::held),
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

    async fn get_from_disk(&self, digest: &Digest) -> Result<Option<Blob>, BlobStoreError> {
        let Some(disk) = &self.disk else {
            return self.durable.get(digest).await;
        };
        if self.is_disabled() {
            self.bypasses.fetch_add(1, Ordering::Relaxed);
            return self.durable.get(digest).await;
        }
        self.get_through(disk, digest).await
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
        let Some(memory) = &self.memory else {
            return self.get_from_disk(digest).await;
        };
        if let Some(bytes) = memory.get(digest) {
            return Ok(Some(self.hit(in_memory(bytes))));
        }
        let Some(blob) = self.get_from_disk(digest).await? else {
            return Ok(None);
        };
        if !memory.admits(blob.size) {
            return Ok(Some(blob));
        }
        let bytes = verified(digest, blob).await?;
        memory.insert(digest, bytes.clone());
        Ok(Some(in_memory(bytes)))
    }

    async fn exists(&self, digest: &Digest) -> Result<bool, BlobStoreError> {
        self.durable.exists(digest).await
    }

    async fn delete(&self, digest: &Digest) -> Result<(), BlobStoreError> {
        self.durable.delete(digest).await?;
        if let Some(memory) = &self.memory {
            memory.discard(digest);
        }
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

/// Reads a small blob whole, and keeps it only if it hashes to its digest.
async fn verified(digest: &Digest, blob: Blob) -> Result<Arc<[u8]>, BlobStoreError> {
    let mut bytes = Vec::with_capacity(blob.size as usize);
    let mut content = blob.content;
    content
        .read_to_end(&mut bytes)
        .await
        .map_err(BlobStoreError::UnreadableContent)?;
    let mut verifier = ContentVerifier::new(digest);
    verifier.update(&bytes);
    verifier.finish()?;
    Ok(bytes.into())
}

fn in_memory(bytes: Arc<[u8]>) -> Blob {
    Blob {
        size: bytes.len() as u64,
        content: Box::pin(std::io::Cursor::new(bytes)),
    }
}
