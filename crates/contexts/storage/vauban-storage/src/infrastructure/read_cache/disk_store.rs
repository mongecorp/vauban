//! The disk tier: a fixed store of digest-named files, claimed at startup (VFR-30, VADR-015).

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{FallocateFlags, fallocate, fstatvfs};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

use super::ReadCacheError;
use crate::contract::BlobStoreError;
use crate::contract::Digest;
use crate::domain::ContentVerifier;
use crate::infrastructure::content::read_up_to;

/// An entry may take at most this fraction of the store, so one large pull cannot flush it.
const ADMISSION_SHARE: u64 = 8;
const CHUNK: usize = 64 * 1024;
const ENTRIES: &str = "entries";
const STAGING: &str = "staging";
const RESERVE: &str = "reserve";

pub(super) struct DiskStore {
    directory: PathBuf,
    size: u64,
    reserve: File,
    ledger: Mutex<Ledger>,
    evictions: AtomicU64,
}

/// Every byte of the store is held by an entry, pending for a fill, or claimed by the reserve.
#[derive(Default)]
struct Ledger {
    held: u64,
    pending: u64,
    reserved: u64,
    clock: u64,
    entries: HashMap<Digest, Entry>,
    recency: BTreeMap<u64, Digest>,
}

struct Entry {
    size: u64,
    used_at: u64,
}

/// Room set aside for one fill, returned by `commit` or `release`.
pub(super) struct Reservation {
    size: u64,
}

pub(super) enum FillError {
    Durable(BlobStoreError),
    Cache(io::Error),
}

impl DiskStore {
    pub(super) fn open(directory: &Path, size: u64) -> Result<Self, ReadCacheError> {
        let unprepared = |source| ReadCacheError::Unprepared {
            directory: directory.to_owned(),
            source,
        };
        let ledger = recognise(directory, size).map_err(unprepared)?;
        let reserve = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(directory.join(RESERVE))
            .map_err(unprepared)?;
        let store = Self {
            directory: directory.to_owned(),
            size,
            reserve,
            ledger: Mutex::new(ledger),
            evictions: AtomicU64::default(),
        };
        store.claim()?;
        Ok(store)
    }

    pub(super) fn evictions(&self) -> u64 {
        self.evictions.load(Ordering::Relaxed)
    }

    /// The entry's path and size, marking it as the most recently used.
    pub(super) fn entry(&self, digest: &Digest) -> Option<(PathBuf, u64)> {
        let mut ledger = self.lock();
        let size = ledger.touch(digest)?;
        Some((self.path_of(digest), size))
    }

    /// Drops an entry from the store, whether or not its file is still there.
    pub(super) fn discard(&self, digest: &Digest) {
        if self.lock().remove(digest).is_some() {
            let _ = fs::remove_file(self.path_of(digest));
        }
    }

    /// Makes room for `size` bytes, or declines a blob too large to be worth admitting.
    pub(super) fn reserve(&self, size: u64) -> io::Result<Option<Reservation>> {
        if size > self.size / ADMISSION_SHARE {
            return Ok(None);
        }
        let mut ledger = self.lock();
        while self.size - ledger.held - ledger.pending < size {
            let Some(digest) = ledger.least_recently_used() else {
                return Ok(None);
            };
            ledger.remove(&digest);
            let _ = fs::remove_file(self.path_of(&digest));
            self.evictions.fetch_add(1, Ordering::Relaxed);
        }
        ledger.pending += size;
        if let Err(error) = self.resize_reserve(&mut ledger) {
            ledger.pending -= size;
            return Err(error);
        }
        Ok(Some(Reservation { size }))
    }

    /// Writes exactly the reserved bytes under a temporary name and publishes them whole.
    pub(super) async fn fill(
        &self,
        digest: &Digest,
        reservation: &Reservation,
        content: &mut (impl AsyncRead + Unpin),
    ) -> Result<PathBuf, FillError> {
        let staged = self
            .directory
            .join(STAGING)
            .join(uuid::Uuid::now_v7().to_string());
        let written = self
            .write_verified(&staged, digest, &mut content.take(reservation.size))
            .await;
        if written.is_err() {
            let _ = tokio::fs::remove_file(&staged).await;
        }
        written?;
        let path = self.path_of(digest);
        tokio::fs::rename(&staged, &path)
            .await
            .map_err(FillError::Cache)?;
        Ok(path)
    }

    pub(super) fn commit(&self, digest: &Digest, reservation: Reservation) {
        let mut ledger = self.lock();
        ledger.pending -= reservation.size;
        ledger.insert(digest.clone(), reservation.size);
    }

    pub(super) fn release(&self, reservation: Reservation) {
        let mut ledger = self.lock();
        ledger.pending -= reservation.size;
        let _ = self.resize_reserve(&mut ledger);
    }

    async fn write_verified(
        &self,
        staged: &Path,
        digest: &Digest,
        content: &mut (impl AsyncRead + Unpin),
    ) -> Result<(), FillError> {
        let mut file = tokio::fs::File::create(staged)
            .await
            .map_err(FillError::Cache)?;
        let mut verifier = ContentVerifier::new(digest);
        let mut buffer = Vec::with_capacity(CHUNK);
        loop {
            read_up_to(content, &mut verifier, &mut buffer, CHUNK)
                .await
                .map_err(FillError::Durable)?;
            if buffer.is_empty() {
                break;
            }
            file.write_all(&buffer).await.map_err(FillError::Cache)?;
        }
        verifier
            .finish()
            .map_err(|mismatch| FillError::Durable(mismatch.into()))?;
        file.sync_all().await.map_err(FillError::Cache)
    }

    /// Takes every byte of the store not held by an entry, failing if the volume cannot give it.
    fn claim(&self) -> Result<(), ReadCacheError> {
        let unprepared = |source: io::Error| ReadCacheError::Unprepared {
            directory: self.directory.clone(),
            source,
        };
        let mut ledger = self.lock();
        let wanted = self.size - ledger.held;
        let statistics = fstatvfs(&self.reserve).map_err(|errno| unprepared(errno.into()))?;
        let reserve_now = self.reserve.metadata().map_err(unprepared)?.blocks() * 512;
        let available = statistics.f_bavail * statistics.f_frsize + reserve_now;
        if available < wanted {
            return Err(ReadCacheError::VolumeTooSmall {
                directory: self.directory.clone(),
                size: self.size,
                shortfall: wanted - available,
            });
        }
        self.resize_reserve(&mut ledger).map_err(unprepared)
    }

    fn resize_reserve(&self, ledger: &mut Ledger) -> io::Result<()> {
        let wanted = self.size - ledger.held - ledger.pending;
        if wanted < ledger.reserved {
            self.reserve.set_len(wanted)?;
        } else if wanted > 0 {
            fallocate(&self.reserve, FallocateFlags::empty(), 0, wanted)?;
        }
        ledger.reserved = wanted;
        Ok(())
    }

    fn path_of(&self, digest: &Digest) -> PathBuf {
        self.directory.join(ENTRIES).join(digest.encoded())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Ledger> {
        self.ledger
            .lock()
            .expect("the ledger is never left half-updated")
    }
}

impl Ledger {
    fn touch(&mut self, digest: &Digest) -> Option<u64> {
        self.clock += 1;
        let entry = self.entries.get_mut(digest)?;
        self.recency.remove(&entry.used_at);
        entry.used_at = self.clock;
        self.recency.insert(self.clock, digest.clone());
        Some(entry.size)
    }

    fn insert(&mut self, digest: Digest, size: u64) {
        self.clock += 1;
        self.held += size;
        self.recency.insert(self.clock, digest.clone());
        let used_at = self.clock;
        if let Some(replaced) = self.entries.insert(digest, Entry { size, used_at }) {
            self.held -= replaced.size;
            self.recency.remove(&replaced.used_at);
        }
    }

    fn remove(&mut self, digest: &Digest) -> Option<u64> {
        let entry = self.entries.remove(digest)?;
        self.recency.remove(&entry.used_at);
        self.held -= entry.size;
        Some(entry.size)
    }

    fn least_recently_used(&self) -> Option<Digest> {
        self.recency.values().next().cloned()
    }
}

/// Keeps the whole entries that fit the store and removes everything else found there.
fn recognise(directory: &Path, size: u64) -> io::Result<Ledger> {
    fs::create_dir_all(directory.join(ENTRIES))?;
    for found in fs::read_dir(directory)? {
        let path = found?.path();
        if !path.ends_with(ENTRIES) && !path.ends_with(RESERVE) {
            remove(&path)?;
        }
    }
    let mut ledger = Ledger::default();
    for found in fs::read_dir(directory.join(ENTRIES))? {
        let found = found?;
        let digest = found
            .file_name()
            .to_str()
            .and_then(|encoded| format!("sha256:{encoded}").parse::<Digest>().ok());
        let length = found.metadata()?.len();
        match digest {
            Some(digest) if found.file_type()?.is_file() && ledger.held + length <= size => {
                ledger.insert(digest, length);
            }
            _ => remove(&found.path())?,
        }
    }
    fs::create_dir_all(directory.join(STAGING))?;
    Ok(ledger)
}

fn remove(path: &Path) -> io::Result<()> {
    match path.is_dir() {
        true => fs::remove_dir_all(path),
        false => fs::remove_file(path),
    }
}
