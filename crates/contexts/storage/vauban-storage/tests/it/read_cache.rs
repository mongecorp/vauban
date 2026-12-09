use crate::support;
use crate::upload_support;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use tempfile::TempDir;
use tokio::io::AsyncRead;
use tokio::sync::Semaphore;
use vauban_storage::contract::Digest;
use vauban_storage::contract::{Blob, BlobStore, BlobStoreError, Stored};
use vauban_storage::infrastructure::filesystem::FilesystemBlobStore;
use vauban_storage::infrastructure::read_cache::{ReadCache, ReadCacheError, ReadCacheSettings};

const STORE_SIZE: u64 = 64 * 1024;
const SMALL: usize = 4 * 1024;
/// One eighth of the store: the largest blob admitted.
const LARGEST_ADMITTED: usize = 8 * 1024;
const LARGE_RELATIVE_TO_THE_STORE: usize = 16 * 1024;
const UNLIMITED: usize = Semaphore::MAX_PERMITS;

/// The durable store as the cache sees it: counted, and able to hold or break a read.
#[derive(Clone)]
struct ObservedDurableStore {
    inner: Arc<FilesystemBlobStore>,
    reads: Arc<AtomicUsize>,
    gate: Arc<Semaphore>,
    breaks_reads: Arc<AtomicBool>,
    corrupts_reads: Arc<AtomicBool>,
}

impl ObservedDurableStore {
    fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    fn hold_reads(&self) {
        self.gate.forget_permits(UNLIMITED);
    }

    fn release_reads(&self) {
        self.gate.add_permits(UNLIMITED);
    }

    fn corrupt_reads(&self, is_corrupt: bool) {
        self.corrupts_reads.store(is_corrupt, Ordering::SeqCst);
    }

    fn break_reads_halfway(&self, is_broken: bool) {
        self.breaks_reads.store(is_broken, Ordering::SeqCst);
    }
}

impl BlobStore for ObservedDurableStore {
    async fn put(
        &self,
        digest: &Digest,
        content: impl AsyncRead + Unpin + Send,
    ) -> Result<Stored, BlobStoreError> {
        self.inner.put(digest, content).await
    }

    async fn get(&self, digest: &Digest) -> Result<Option<Blob>, BlobStoreError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let _permit = self.gate.acquire().await.expect("the gate stays open");
        let Some(blob) = self.inner.get(digest).await? else {
            return Ok(None);
        };
        if self.corrupts_reads.load(Ordering::SeqCst) {
            let mut bytes = Vec::new();
            let mut content = blob.content;
            tokio::io::AsyncReadExt::read_to_end(&mut content, &mut bytes)
                .await
                .map_err(BlobStoreError::UnreadableContent)?;
            bytes[0] ^= 0xff;
            return Ok(Some(Blob {
                size: blob.size,
                content: Box::pin(std::io::Cursor::new(bytes)),
            }));
        }
        if !self.breaks_reads.load(Ordering::SeqCst) {
            return Ok(Some(blob));
        }
        let broken = tokio::io::AsyncReadExt::chain(
            tokio::io::AsyncReadExt::take(blob.content, blob.size / 2),
            BrokenContent,
        );
        Ok(Some(Blob {
            size: blob.size,
            content: Box::pin(broken),
        }))
    }

    async fn exists(&self, digest: &Digest) -> Result<bool, BlobStoreError> {
        self.inner.exists(digest).await
    }

    async fn delete(&self, digest: &Digest) -> Result<(), BlobStoreError> {
        self.inner.delete(digest).await
    }
}

struct BrokenContent;

impl AsyncRead for BrokenContent {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()))
    }
}

struct Fixture {
    durable: ObservedDurableStore,
    cache: Arc<ReadCache<ObservedDurableStore>>,
    directory: PathBuf,
    _root: TempDir,
}

impl Fixture {
    async fn with_store_of(size: u64) -> Self {
        Self::with_tiers(0, size).await
    }

    async fn with_tiers(memory_size: u64, disk_size: u64) -> Self {
        let root = TempDir::new().expect("a temporary directory");
        let durable = ObservedDurableStore {
            inner: Arc::new(
                FilesystemBlobStore::open(&root.path().join("durable"), 1)
                    .await
                    .expect("one replica is allowed"),
            ),
            reads: Arc::default(),
            gate: Arc::new(Semaphore::new(UNLIMITED)),
            breaks_reads: Arc::default(),
            corrupts_reads: Arc::default(),
        };
        let directory = root.path().join("cache");
        let cache = Arc::new(open_cache(durable.clone(), &directory, memory_size, disk_size).await);
        Self {
            durable,
            cache,
            directory,
            _root: root,
        }
    }

    async fn stored_blob(&self, size: usize) -> (Digest, Vec<u8>) {
        let (digest, content) = support::blob(size);
        self.durable.put(&digest, content.as_slice()).await.unwrap();
        (digest, content)
    }

    async fn reopened(self) -> Self {
        drop(self.cache);
        let cache =
            Arc::new(open_cache(self.durable.clone(), &self.directory, 0, STORE_SIZE).await);
        Self { cache, ..self }
    }
}

async fn open_cache(
    durable: ObservedDurableStore,
    directory: &Path,
    memory_size: u64,
    disk_size: u64,
) -> ReadCache<ObservedDurableStore> {
    ReadCache::open(
        durable,
        ReadCacheSettings {
            directory: directory.to_owned(),
            memory_size,
            disk_size,
        },
    )
    .await
    .expect("the volume holds the store")
}

async fn open_store() -> (ReadCache<FilesystemBlobStore>, TempDir) {
    let root = TempDir::new().expect("a temporary directory");
    let durable = FilesystemBlobStore::open(&root.path().join("durable"), 1)
        .await
        .expect("one replica is allowed");
    let settings = ReadCacheSettings {
        directory: root.path().join("cache"),
        memory_size: 1024 * 1024,
        disk_size: 64 * 1024 * 1024,
    };
    let cache = ReadCache::open(durable, settings)
        .await
        .expect("the volume holds the store");
    (cache, root)
}

durable_store_specification!(open_store());
blob_uploads_specification!(open_store());

fn occupancy(directory: &Path) -> u64 {
    std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .map(|path| match path.is_dir() {
            true => occupancy(&path),
            false => path.metadata().unwrap().len(),
        })
        .sum()
}

#[tokio::test]
async fn serves_a_missed_blob_from_the_durable_store_and_then_from_the_cache() {
    let fixture = Fixture::with_store_of(STORE_SIZE).await;
    let (digest, content) = fixture.stored_blob(SMALL).await;
    assert_eq!(
        support::read_back(&*fixture.cache, &digest).await,
        Some(content.clone())
    );
    assert_eq!(
        support::read_back(&*fixture.cache, &digest).await,
        Some(content)
    );
    assert_eq!(fixture.durable.reads(), 1);
    assert_eq!(fixture.cache.statistics().hits, 1);
    assert_eq!(fixture.cache.statistics().misses, 1);
}

#[tokio::test]
async fn a_volume_too_small_for_the_store_fails_at_startup_naming_the_shortfall() {
    let root = TempDir::new().unwrap();
    let durable = FilesystemBlobStore::open(&root.path().join("durable"), 1)
        .await
        .unwrap();
    let settings = ReadCacheSettings {
        directory: root.path().join("cache"),
        memory_size: 0,
        disk_size: 1 << 60,
    };
    let refused = ReadCache::open(durable, settings).await;
    let Err(error @ ReadCacheError::VolumeTooSmall { .. }) = refused else {
        panic!("a store larger than its volume is refused");
    };
    assert!(error.to_string().contains("short by"), "{error}");
}

#[tokio::test]
async fn claims_its_whole_size_at_startup() {
    let fixture = Fixture::with_store_of(STORE_SIZE).await;
    assert_eq!(occupancy(&fixture.directory), STORE_SIZE);
}

#[tokio::test]
async fn occupancy_stays_at_the_store_size_however_much_is_read() {
    let fixture = Fixture::with_store_of(STORE_SIZE).await;
    for _ in 0..40 {
        let (digest, _) = fixture.stored_blob(SMALL).await;
        support::read_back(&*fixture.cache, &digest).await;
        assert_eq!(occupancy(&fixture.directory), STORE_SIZE);
    }
}

#[tokio::test]
async fn a_store_sized_zero_serves_every_blob_from_the_durable_store() {
    let fixture = Fixture::with_store_of(0).await;
    let (digest, content) = fixture.stored_blob(SMALL).await;
    assert_eq!(
        support::read_back(&*fixture.cache, &digest).await,
        Some(content.clone())
    );
    assert_eq!(
        support::read_back(&*fixture.cache, &digest).await,
        Some(content)
    );
    assert_eq!(fixture.durable.reads(), 2);
}

#[tokio::test]
async fn a_store_sized_zero_claims_no_volume() {
    let fixture = Fixture::with_store_of(0).await;
    assert!(!fixture.directory.exists());
}

#[tokio::test]
async fn concurrent_misses_for_one_digest_fetch_it_once() {
    let fixture = Fixture::with_store_of(STORE_SIZE).await;
    let (digest, content) = fixture.stored_blob(SMALL).await;
    fixture.durable.hold_reads();
    let readers: Vec<_> = (0..8)
        .map(|_| {
            let (cache, digest) = (fixture.cache.clone(), digest.clone());
            tokio::spawn(async move { support::read_back(&*cache, &digest).await })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(100)).await;
    fixture.durable.release_reads();
    for reader in readers {
        assert_eq!(reader.await.unwrap(), Some(content.clone()));
    }
    assert_eq!(fixture.durable.reads(), 1);
}

#[tokio::test]
async fn a_blob_large_relative_to_the_store_is_served_but_never_admitted() {
    let fixture = Fixture::with_store_of(STORE_SIZE).await;
    let (digest, content) = fixture.stored_blob(LARGE_RELATIVE_TO_THE_STORE).await;
    assert_eq!(
        support::read_back(&*fixture.cache, &digest).await,
        Some(content.clone())
    );
    assert_eq!(
        support::read_back(&*fixture.cache, &digest).await,
        Some(content)
    );
    assert_eq!(fixture.durable.reads(), 2);
}

#[tokio::test]
async fn evicts_the_least_recently_used_blob_to_admit_another() {
    let fixture = Fixture::with_store_of(STORE_SIZE).await;
    let mut held = Vec::new();
    for _ in 0..8 {
        let (digest, _) = fixture.stored_blob(LARGEST_ADMITTED).await;
        support::read_back(&*fixture.cache, &digest).await;
        held.push(digest);
    }
    support::read_back(&*fixture.cache, &held[0]).await;
    let (newcomer, _) = fixture.stored_blob(LARGEST_ADMITTED).await;
    support::read_back(&*fixture.cache, &newcomer).await;
    let reads_before = fixture.durable.reads();

    support::read_back(&*fixture.cache, &held[0]).await;
    assert_eq!(
        fixture.durable.reads(),
        reads_before,
        "the recently used blob stays"
    );
    support::read_back(&*fixture.cache, &held[1]).await;
    assert_eq!(
        fixture.durable.reads(),
        reads_before + 1,
        "the least recently used goes"
    );
    assert!(fixture.cache.statistics().evictions >= 1);
}

#[tokio::test]
async fn an_interrupted_fill_is_never_served() {
    let fixture = Fixture::with_store_of(STORE_SIZE).await;
    let (digest, content) = fixture.stored_blob(SMALL).await;
    fixture.durable.break_reads_halfway(true);
    assert!(fixture.cache.get(&digest).await.is_err());
    fixture.durable.break_reads_halfway(false);
    assert_eq!(
        support::read_back(&*fixture.cache, &digest).await,
        Some(content)
    );
    assert_eq!(fixture.durable.reads(), 2);
}

#[tokio::test]
async fn a_cached_blob_is_served_from_the_cache_after_a_restart() {
    let fixture = Fixture::with_store_of(STORE_SIZE).await;
    let (digest, content) = fixture.stored_blob(SMALL).await;
    support::read_back(&*fixture.cache, &digest).await;
    let fixture = fixture.reopened().await;
    assert_eq!(
        support::read_back(&*fixture.cache, &digest).await,
        Some(content)
    );
    assert_eq!(fixture.durable.reads(), 1);
}

#[tokio::test]
async fn unrecognised_files_are_discarded_at_startup() {
    let fixture = Fixture::with_store_of(STORE_SIZE).await;
    let strangers = [
        fixture.directory.join("stray"),
        fixture.directory.join("entries").join("not-a-digest"),
        fixture.directory.join("staging").join("half-written"),
    ];
    for stranger in &strangers {
        std::fs::write(stranger, b"unrecognised").unwrap();
    }
    let fixture = fixture.reopened().await;
    for stranger in &strangers {
        assert!(!stranger.exists(), "{} was kept", stranger.display());
    }
    assert_eq!(occupancy(&fixture.directory), STORE_SIZE);
}

#[tokio::test]
async fn a_cache_entry_removed_underneath_is_served_from_the_durable_store() {
    let fixture = Fixture::with_store_of(STORE_SIZE).await;
    let (digest, content) = fixture.stored_blob(SMALL).await;
    support::read_back(&*fixture.cache, &digest).await;
    std::fs::remove_dir_all(&fixture.directory).unwrap();
    assert_eq!(
        support::read_back(&*fixture.cache, &digest).await,
        Some(content)
    );
    assert_eq!(fixture.cache.statistics().bypasses, 1);
}

#[tokio::test]
async fn repeated_cache_failures_disable_the_cache() {
    let fixture = Fixture::with_store_of(STORE_SIZE).await;
    std::fs::remove_dir_all(&fixture.directory).unwrap();
    for _ in 0..8 {
        let (digest, content) = fixture.stored_blob(SMALL).await;
        assert_eq!(
            support::read_back(&*fixture.cache, &digest).await,
            Some(content)
        );
    }
    for layout in ["entries", "staging"] {
        std::fs::create_dir_all(fixture.directory.join(layout)).unwrap();
    }
    let (digest, _) = fixture.stored_blob(SMALL).await;
    let reads_before = fixture.durable.reads();
    support::read_back(&*fixture.cache, &digest).await;
    support::read_back(&*fixture.cache, &digest).await;
    assert_eq!(
        fixture.durable.reads(),
        reads_before + 2,
        "a disabled cache stays out of the way"
    );
    assert!(fixture.cache.statistics().is_disabled);
}

#[tokio::test]
async fn serves_a_small_blob_from_memory_after_its_first_read() {
    let fixture = Fixture::with_tiers(STORE_SIZE, 0).await;
    let (digest, content) = fixture.stored_blob(SMALL).await;
    assert_eq!(
        support::read_back(&*fixture.cache, &digest).await,
        Some(content.clone())
    );
    assert_eq!(
        support::read_back(&*fixture.cache, &digest).await,
        Some(content)
    );
    assert_eq!(fixture.durable.reads(), 1);
    assert!(!fixture.directory.exists(), "no disk tier was claimed");
}

#[tokio::test]
async fn leaves_a_blob_too_large_for_memory_to_the_disk() {
    let fixture = Fixture::with_tiers(16 * 1024, STORE_SIZE).await;
    let (digest, content) = fixture.stored_blob(SMALL).await;
    support::read_back(&*fixture.cache, &digest).await;
    assert_eq!(
        support::read_back(&*fixture.cache, &digest).await,
        Some(content)
    );
    assert_eq!(fixture.durable.reads(), 1);
    assert!(
        fixture
            .directory
            .join("entries")
            .join(digest.encoded())
            .exists()
    );
}

#[tokio::test]
async fn memory_evicts_the_least_recently_used_blob_to_admit_another() {
    let fixture = Fixture::with_tiers(STORE_SIZE, 0).await;
    let mut held = Vec::new();
    for _ in 0..8 {
        let (digest, _) = fixture.stored_blob(LARGEST_ADMITTED).await;
        support::read_back(&*fixture.cache, &digest).await;
        held.push(digest);
    }
    support::read_back(&*fixture.cache, &held[0]).await;
    let (newcomer, _) = fixture.stored_blob(LARGEST_ADMITTED).await;
    support::read_back(&*fixture.cache, &newcomer).await;
    let reads_before = fixture.durable.reads();

    support::read_back(&*fixture.cache, &held[0]).await;
    assert_eq!(
        fixture.durable.reads(),
        reads_before,
        "the recently used blob stays"
    );
    support::read_back(&*fixture.cache, &held[1]).await;
    assert_eq!(
        fixture.durable.reads(),
        reads_before + 1,
        "the least recently used goes"
    );
}

#[tokio::test]
async fn never_keeps_in_memory_bytes_that_miss_their_digest() {
    let fixture = Fixture::with_tiers(STORE_SIZE, 0).await;
    let (digest, content) = fixture.stored_blob(SMALL).await;
    fixture.durable.corrupt_reads(true);
    assert!(matches!(
        fixture.cache.get(&digest).await,
        Err(BlobStoreError::DigestMismatch(_))
    ));
    fixture.durable.corrupt_reads(false);
    assert_eq!(
        support::read_back(&*fixture.cache, &digest).await,
        Some(content)
    );
    assert_eq!(fixture.durable.reads(), 2);
}

#[tokio::test]
async fn keeps_a_blob_large_relative_to_memory_out_of_it() {
    let fixture = Fixture::with_tiers(16 * 1024, 0).await;
    let (digest, content) = fixture.stored_blob(SMALL).await;
    support::read_back(&*fixture.cache, &digest).await;
    assert_eq!(
        support::read_back(&*fixture.cache, &digest).await,
        Some(content)
    );
    assert_eq!(fixture.durable.reads(), 2);
}

#[tokio::test]
async fn exports_its_hits_misses_evictions_bypasses_and_the_bytes_it_holds() {
    let fixture = Fixture::with_store_of(STORE_SIZE).await;
    let (digest, _) = fixture.stored_blob(SMALL).await;
    support::read_back(&*fixture.cache, &digest).await;
    support::read_back(&*fixture.cache, &digest).await;
    let samples = fixture.cache.statistics().samples();
    let exported: Vec<(&str, f64)> = samples
        .iter()
        .map(|sample| (sample.name, sample.value))
        .collect();
    assert_eq!(
        exported,
        vec![
            ("vauban_read_cache_hits_total", 1.0),
            ("vauban_read_cache_misses_total", 1.0),
            ("vauban_read_cache_evictions_total", 0.0),
            ("vauban_read_cache_bypasses_total", 0.0),
            ("vauban_read_cache_disabled", 0.0),
            ("vauban_read_cache_size_bytes", SMALL as f64),
        ]
    );
}

#[tokio::test]
async fn holds_what_both_tiers_hold() {
    let fixture = Fixture::with_tiers(STORE_SIZE, STORE_SIZE).await;
    let (digest, _) = fixture.stored_blob(SMALL).await;

    support::read_back(&*fixture.cache, &digest).await;
    support::read_back(&*fixture.cache, &digest).await;

    assert_eq!(fixture.cache.statistics().held_bytes, 2 * SMALL as u64);
}
