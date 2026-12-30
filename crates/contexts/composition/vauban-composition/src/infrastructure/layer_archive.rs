//! A layer's tar archive, inflated under T1's limits; only package databases are kept, in memory.

use std::cell::Cell;
use std::collections::HashSet;
use std::io::{self, Cursor, Read};
use std::time::Instant;

use crate::application::port::TraversalError;
use crate::contract::Limit;
use crate::domain::{
    EscapesRoot, LARGEST_COMPOSITION, LanguageManifest, LayerEntry, PackageDatabases, Reading,
    SAME_FILE_TWICE, TraversalLimits, crate_manifest, installed_path, is_elf, read_embedded_list,
};

const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

/// The most an entry's headers take, its long names and extensions included.
const LARGEST_HEADERS: u64 = 1 << 20;
const TAR_BLOCK: u64 = 512;

/// One image's traversal: its limits span every layer, applied in order.
pub struct Traversal {
    limits: TraversalLimits,
    image_bytes_left: u64,
    started: Instant,
    entries: usize,
    databases: PackageDatabases,
    packing: Packing,
    /// For a package, the paths its files were read at so far.
    read_at: HashSet<String>,
    read_at_bytes: u64,
}

/// How what is traversed packs its files.
enum Packing {
    /// Each where the image has it.
    Layer,
    NpmTarball,
    Crate,
}

impl Traversal {
    pub fn new(limits: TraversalLimits) -> Self {
        Self {
            image_bytes_left: limits.inflated_bytes_per_image,
            limits,
            started: Instant::now(),
            entries: 0,
            databases: PackageDatabases::default(),
            packing: Packing::Layer,
            read_at: HashSet::new(),
            read_at_bytes: 0,
        }
    }

    /// An npm tarball's traversal: each file is read where npm installs it.
    pub fn of_npm_tarball(limits: TraversalLimits) -> Self {
        Self {
            packing: Packing::NpmTarball,
            ..Self::new(limits)
        }
    }

    /// A `.crate`'s traversal: its own manifest is read, and nothing else it packs.
    pub fn of_crate(limits: TraversalLimits) -> Self {
        Self {
            packing: Packing::Crate,
            ..Self::new(limits)
        }
    }

    pub fn finish(self) -> PackageDatabases {
        self.databases
    }

    pub fn apply(&mut self, layer: usize, compressed: impl Read) -> Result<(), TraversalError> {
        let is_bound_by_the_image = self.image_bytes_left < self.limits.inflated_bytes_per_layer;
        let budget = self
            .image_bytes_left
            .min(self.limits.inflated_bytes_per_layer);
        let position = Position::default();
        let mut inflated = Inflated {
            position: &position,
            inner: decompress(compressed).map_err(|source| unreadable(layer, source))?,
            remaining: budget,
            is_exhausted: false,
        };
        let crossed = |limit| TraversalError::LimitCrossed { layer, limit };
        let result = self.apply_archive(layer, tar::Archive::new(&mut inflated), &position);
        self.image_bytes_left -= budget - inflated.remaining;
        match result {
            Err(TraversalError::UnreadableLayer { .. }) if inflated.is_exhausted => {
                Err(crossed(if is_bound_by_the_image {
                    Limit::InflatedBytesPerImage
                } else {
                    Limit::InflatedBytesPerLayer
                }))
            }
            other => other,
        }
    }

    fn apply_archive(
        &mut self,
        layer: usize,
        mut archive: tar::Archive<impl Read>,
        position: &Position,
    ) -> Result<(), TraversalError> {
        let entries = archive
            .entries()
            .map_err(|source| unreadable(layer, source))?;
        for entry in entries {
            let entry = entry.map_err(|source| unreadable(layer, source))?;
            position
                .expect_headers_past(&entry)
                .map_err(|source| unreadable(layer, source))?;
            self.apply_entry(layer, entry)?;
        }
        Ok(())
    }

    fn apply_entry(
        &mut self,
        layer: usize,
        mut entry: tar::Entry<impl Read>,
    ) -> Result<(), TraversalError> {
        let crossed = |limit| TraversalError::LimitCrossed { layer, limit };
        self.entries += 1;
        if self.entries > self.limits.entries {
            return Err(crossed(Limit::Entries));
        }
        if self.started.elapsed() >= self.limits.duration {
            return Err(crossed(Limit::Duration));
        }
        let raw_path = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
        if raw_path.split('/').filter(|part| !part.is_empty()).count() > self.limits.path_depth {
            return Err(crossed(Limit::PathDepth));
        }
        let kind = entry.header().entry_type();
        let change = LayerEntry::read(&raw_path, kind.is_dir())
            .map_err(|EscapesRoot(path)| TraversalError::EscapesRoot { layer, path })?;
        self.databases.apply(layer, &change);
        let LayerEntry::Writes(path) = change else {
            return Ok(());
        };
        if !kind.is_file() {
            return Ok(());
        }
        let Some(path) = self.read_where(layer, path)? else {
            return Ok(());
        };
        let manifest = match self.packing {
            Packing::Crate => Some(LanguageManifest::Crate),
            Packing::Layer | Packing::NpmTarball => LanguageManifest::at(&path),
        };
        if let Some(manifest) = manifest {
            return self.apply_manifest(layer, path, manifest, entry);
        }
        if !PackageDatabases::is_kept(&path) {
            let is_executable = entry.header().mode().is_ok_and(|mode| mode & 0o111 != 0);
            if is_executable {
                return self.apply_executable(layer, path, entry);
            }
            return Ok(());
        }
        let held = self
            .databases
            .database_bytes()
            .saturating_add(path.len() as u64)
            .saturating_add(entry.size());
        if held > self.limits.package_database_bytes {
            return Err(crossed(Limit::PackageDatabaseBytes));
        }
        let mut contents = Vec::with_capacity(entry.size() as usize);
        entry
            .read_to_end(&mut contents)
            .map_err(|source| unreadable(layer, source))?;
        self.databases.record(layer, path, contents);
        Ok(())
    }
}

impl Traversal {
    /// Where the file written at `path` is read: in an npm tarball, where npm installs it, and
    /// nowhere when it is at the tarball's top; in a crate, nowhere but its own manifest. A
    /// package's file is read at one path once.
    fn read_where(&mut self, layer: usize, path: String) -> Result<Option<String>, TraversalError> {
        let path = match self.packing {
            Packing::Layer => return Ok(Some(path)),
            Packing::NpmTarball => installed_path(&path),
            Packing::Crate => crate_manifest::is_its_own(&path).then_some(path),
        };
        let Some(path) = path else {
            return Ok(None);
        };
        if !self.read_at.insert(path.clone()) {
            let reading = Reading::unreadable(&path, SAME_FILE_TWICE);
            self.keep_reading(layer, path, reading)?;
            return Ok(None);
        }
        self.read_at_bytes += path.len() as u64;
        if self.read_at_bytes > self.limits.package_database_bytes {
            return Err(TraversalError::LimitCrossed {
                layer,
                limit: Limit::PackageDatabaseBytes,
            });
        }
        Ok(Some(path))
    }

    /// Keeps a file's reading, unless the image's readings then outweigh a composition.
    fn keep_reading(
        &mut self,
        layer: usize,
        path: String,
        reading: Reading,
    ) -> Result<(), TraversalError> {
        self.databases.record_reading(layer, path, reading);
        if self.databases.reading_bytes() > LARGEST_COMPOSITION {
            return Err(TraversalError::LimitCrossed {
                layer,
                limit: Limit::CompositionBytes,
            });
        }
        Ok(())
    }

    /// A language manifest is read whole, within the size limit, for the components it names.
    fn apply_manifest(
        &mut self,
        layer: usize,
        path: String,
        manifest: LanguageManifest,
        mut entry: tar::Entry<impl Read>,
    ) -> Result<(), TraversalError> {
        let limit = self.limits.language_manifest_bytes(manifest);
        if entry.size() > limit {
            let reading = Reading::unreadable(&path, manifest.too_large());
            return self.keep_reading(layer, path, reading);
        }
        let mut contents = Vec::with_capacity(entry.size() as usize);
        entry
            .read_to_end(&mut contents)
            .map_err(|source| unreadable(layer, source))?;
        let reading = manifest.read(&path, &contents, limit);
        self.keep_reading(layer, path, reading)
    }

    /// An ELF executable is read whole, within the size limit, for the list it may embed.
    fn apply_executable(
        &mut self,
        layer: usize,
        path: String,
        mut entry: tar::Entry<impl Read>,
    ) -> Result<(), TraversalError> {
        let mut magic = [0u8; 4];
        let read =
            read_up_to(&mut entry, &mut magic).map_err(|source| unreadable(layer, source))?;
        if !is_elf(&magic[..read]) {
            return Ok(());
        }
        if entry.size() > self.limits.executable_bytes {
            let reading = Reading::unreadable(
                &path,
                "an executable larger than the executable size limit is not read",
            );
            return self.keep_reading(layer, path, reading);
        }
        let mut executable = Vec::with_capacity(entry.size() as usize);
        executable.extend_from_slice(&magic);
        entry
            .read_to_end(&mut executable)
            .map_err(|source| unreadable(layer, source))?;
        if let Some(reading) = read_embedded_list(&path, &executable) {
            self.keep_reading(layer, path, reading)?;
        }
        Ok(())
    }
}

fn unreadable(layer: usize, source: io::Error) -> TraversalError {
    TraversalError::UnreadableLayer { layer, source }
}

/// Inflates by magic number: gzip, zstd, or an uncompressed tar.
fn decompress<'a>(mut compressed: impl Read + 'a) -> io::Result<Box<dyn Read + 'a>> {
    let mut magic = [0u8; 4];
    let read = read_up_to(&mut compressed, &mut magic)?;
    let stream = Cursor::new(magic[..read].to_vec()).chain(compressed);
    let magic = &magic[..read];
    if magic.starts_with(&GZIP_MAGIC) {
        return Ok(Box::new(flate2::read::GzDecoder::new(stream)));
    }
    if magic == ZSTD_MAGIC {
        return Ok(Box::new(zstd::stream::read::Decoder::new(stream)?));
    }
    Ok(Box::new(stream))
}

fn read_up_to(source: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match source.read(&mut buffer[filled..])? {
            0 => break,
            read => filled += read,
        }
    }
    Ok(filled)
}

/// Counts inflated bytes and fails the read once the budget is spent, so a bomb is never inflated.
struct Inflated<'p, R> {
    position: &'p Position,
    inner: R,
    remaining: u64,
    is_exhausted: bool,
}

impl<R: Read> Read for Inflated<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            self.is_exhausted = true;
            return Err(io::Error::other("the inflated size limit was reached"));
        }
        if self.position.is_past_the_headers() {
            return Err(io::Error::other(
                "an entry's headers are larger than are read",
            ));
        }
        let allowed = buffer
            .len()
            .min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
        let read = self.inner.read(&mut buffer[..allowed])?;
        self.remaining -= read as u64;
        self.position.advance(read as u64);
        Ok(read)
    }
}

/// How far an archive is read, and how far its next entry's headers may go.
struct Position {
    read: Cell<u64>,
    headers_end: Cell<u64>,
}

impl Default for Position {
    fn default() -> Self {
        Self {
            read: Cell::new(0),
            headers_end: Cell::new(LARGEST_HEADERS),
        }
    }
}

impl Position {
    fn advance(&self, read: u64) {
        self.read.set(self.read.get() + read);
    }

    fn is_past_the_headers(&self) -> bool {
        self.read.get() >= self.headers_end.get()
    }

    /// Lets the headers that follow `entry`, whose own were just read, take their share.
    fn expect_headers_past(&self, entry: &tar::Entry<impl Read>) -> io::Result<()> {
        let header = entry.header();
        let stored = match header.entry_type().is_gnu_sparse() {
            true => header.entry_size()?,
            false => entry.size(),
        };
        let headers_start = self.read.get().saturating_add(stored);
        self.headers_end
            .set(headers_start.saturating_add(TAR_BLOCK + LARGEST_HEADERS));
        Ok(())
    }
}
