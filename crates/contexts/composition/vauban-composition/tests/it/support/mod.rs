//! Layers built in memory, so hostile and corrupt inputs are written by the test itself, and a
//! durable store that serves them through the storage context's published contract.
#![allow(dead_code)]

use std::collections::HashMap;
use std::io::Write;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use flate2::Compression;
use flate2::write::GzEncoder;
use tokio::io::{AsyncRead, AsyncReadExt};
use vauban_registry::contract::{HeldMediaTypes, PlacementsError};
use vauban_storage::contract::{Blob, BlobContent, BlobStore, BlobStoreError, Digest, Stored};

pub const DPKG_STATUS: &str = "var/lib/dpkg/status";

pub enum Entry<'a> {
    File(&'a str, &'a [u8]),
    Executable(&'a str, &'a [u8]),
    Directory(&'a str),
    Symlink(&'a str, &'a str),
}

pub fn layer(entries: &[Entry]) -> Vec<u8> {
    let mut builder = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    for entry in entries {
        let mut header = tar::Header::new_gnu();
        match entry {
            Entry::File(path, contents) => {
                header.set_size(contents.len() as u64);
                header.set_mode(0o644);
                header.set_entry_type(tar::EntryType::Regular);
                set_raw_path(&mut header, path);
                header.set_cksum();
                builder
                    .append(&header, *contents)
                    .expect("appending to memory");
            }
            Entry::Executable(path, contents) => {
                header.set_size(contents.len() as u64);
                header.set_mode(0o755);
                header.set_entry_type(tar::EntryType::Regular);
                set_raw_path(&mut header, path);
                header.set_cksum();
                builder
                    .append(&header, *contents)
                    .expect("appending to memory");
            }
            Entry::Directory(path) => {
                header.set_size(0);
                header.set_mode(0o755);
                header.set_entry_type(tar::EntryType::Directory);
                set_raw_path(&mut header, path);
                header.set_cksum();
                builder
                    .append(&header, std::io::empty())
                    .expect("appending to memory");
            }
            Entry::Symlink(path, target) => {
                header.set_size(0);
                header.set_entry_type(tar::EntryType::Symlink);
                set_raw_path(&mut header, path);
                header.set_link_name(target).expect("a short link target");
                header.set_cksum();
                builder
                    .append(&header, std::io::empty())
                    .expect("appending to memory");
            }
        }
    }
    builder
        .into_inner()
        .expect("finishing the archive")
        .finish()
        .expect("finishing the gzip stream")
}

/// Writes the name bytes as given, `..` included — `set_path` would refuse the hostile ones.
fn set_raw_path(header: &mut tar::Header, path: &str) {
    let name = &mut header.as_old_mut().name;
    name.fill(0);
    name[..path.len()].copy_from_slice(path.as_bytes());
}

/// A gzip stream far larger inflated than on the wire: the decompression bomb of T1.
pub fn bomb(inflated_bytes: u64) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder
        .write_all(padding_header(inflated_bytes).as_bytes())
        .expect("writing to memory");
    let zeros = vec![0u8; 1 << 20];
    for _ in 0..inflated_bytes / zeros.len() as u64 {
        encoder.write_all(&zeros).expect("writing to memory");
    }
    encoder.finish().expect("finishing the gzip stream")
}

fn padding_header(size: u64) -> tar::Header {
    let mut header = tar::Header::new_gnu();
    header.set_size(size);
    header.set_mode(0o644);
    header.set_entry_type(tar::EntryType::Regular);
    header.set_path("var/tmp/padding").expect("a valid path");
    header.set_cksum();
    header
}

enum Stocked {
    Bytes(Vec<u8>),
    /// An uncompressed tar whose single entry never ends: only a stream can be read from it.
    Endless,
}

/// The durable store in memory, holding each layer under a digest of its position.
#[derive(Default)]
pub struct MemoryStore {
    blobs: Mutex<HashMap<Digest, Stocked>>,
    reads: AtomicUsize,
}

impl MemoryStore {
    pub fn of(layers: &[Vec<u8>]) -> (Self, Vec<Digest>) {
        let store = Self::default();
        let digests = layers
            .iter()
            .map(|bytes| store.stock(Stocked::Bytes(bytes.clone())))
            .collect();
        (store, digests)
    }

    pub fn endless() -> (Self, Vec<Digest>) {
        let store = Self::default();
        let digest = store.stock(Stocked::Endless);
        (store, vec![digest])
    }

    /// Holds `bytes` under a digest no other test uses, as a pushed manifest would be.
    /// How many objects it has handed out.
    pub fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    pub fn hold_manifest(&self, bytes: Vec<u8>) -> Digest {
        let digest: Digest = format!(
            "sha256:{}{}",
            uuid::Uuid::now_v7().simple(),
            uuid::Uuid::now_v7().simple()
        )
        .parse()
        .expect("a valid digest");
        let mut blobs = self.blobs.lock().expect("an unpoisoned store");
        blobs.insert(digest.clone(), Stocked::Bytes(bytes));
        digest
    }

    fn stock(&self, stocked: Stocked) -> Digest {
        let mut blobs = self.blobs.lock().expect("an unpoisoned store");
        let digest = position_digest(blobs.len());
        blobs.insert(digest.clone(), stocked);
        digest
    }
}

pub const IMAGE_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub const IMAGE_INDEX: &str = "application/vnd.oci.image.index.v1+json";

pub fn image_manifest(layers: &[Digest]) -> Vec<u8> {
    manifest("application/vnd.oci.image.config.v1+json", layers)
}

/// An OCI manifest whose config names what it is: an image, or any other artefact.
pub fn manifest(config_media_type: &str, layers: &[Digest]) -> Vec<u8> {
    manifest_with_config(config_media_type, &position_digest(999), layers)
}

/// A config that describes no root filesystem, as a Helm chart's or an SBOM's.
pub const NO_ROOT_FILESYSTEM: &[u8] = br#"{"apiVersion":"v2","name":"chart","version":"1.0.0"}"#;

/// An OCI manifest whose config, stored as `config`, is declared as `config_media_type`.
pub fn manifest_with_config(
    config_media_type: &str,
    config: &Digest,
    layers: &[Digest],
) -> Vec<u8> {
    let layers: Vec<serde_json::Value> = layers
        .iter()
        .map(|digest| {
            serde_json::json!({
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": digest.to_string(),
                "size": 1,
            })
        })
        .collect();
    serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": IMAGE_MANIFEST,
        "config": {
            "mediaType": config_media_type,
            "digest": config.to_string(),
            "size": 1,
        },
        "layers": layers,
    }))
    .expect("a JSON manifest")
}

pub fn position_digest(position: usize) -> Digest {
    format!("sha256:{position:064x}")
        .parse()
        .expect("a valid digest")
}

impl BlobStore for MemoryStore {
    async fn put(
        &self,
        digest: &Digest,
        mut content: impl AsyncRead + Unpin + Send,
    ) -> Result<Stored, BlobStoreError> {
        let mut bytes = Vec::new();
        content
            .read_to_end(&mut bytes)
            .await
            .map_err(BlobStoreError::UnreadableContent)?;
        let mut blobs = self.blobs.lock().expect("an unpoisoned store");
        blobs.insert(digest.clone(), Stocked::Bytes(bytes));
        Ok(Stored::Written)
    }

    async fn get(&self, digest: &Digest) -> Result<Option<Blob>, BlobStoreError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let blobs = self.blobs.lock().expect("an unpoisoned store");
        let blob = blobs.get(digest).map(|stocked| match stocked {
            Stocked::Bytes(bytes) => Blob {
                size: bytes.len() as u64,
                content: Box::pin(std::io::Cursor::new(bytes.clone())) as BlobContent,
            },
            Stocked::Endless => Blob {
                size: u64::MAX,
                content: Box::pin(AsyncReadExt::chain(
                    std::io::Cursor::new(padding_header(u64::MAX >> 4).as_bytes().to_vec()),
                    tokio::io::repeat(0),
                )),
            },
        });
        Ok(blob)
    }

    async fn exists(&self, digest: &Digest) -> Result<bool, BlobStoreError> {
        let blobs = self.blobs.lock().expect("an unpoisoned store");
        Ok(blobs.contains_key(digest))
    }

    async fn delete(&self, digest: &Digest) -> Result<(), BlobStoreError> {
        let mut blobs = self.blobs.lock().expect("an unpoisoned store");
        blobs.remove(digest);
        Ok(())
    }
}

/// A little-endian ELF64 executable holding `sections`, each named in a section-name table.
pub fn elf(sections: &[(&str, &[u8])]) -> Vec<u8> {
    let mut names = vec![0u8];
    let mut name_offsets = Vec::new();
    for (name, _) in sections.iter().chain([(".shstrtab", &[][..])].iter()) {
        name_offsets.push(names.len() as u32);
        names.extend_from_slice(name.as_bytes());
        names.push(0);
    }
    let mut body = Vec::new();
    let mut placed = Vec::new();
    for (_, contents) in sections {
        placed.push((64 + body.len() as u64, contents.len() as u64));
        body.extend_from_slice(contents);
    }
    placed.push((64 + body.len() as u64, names.len() as u64));
    body.extend_from_slice(&names);
    let section_headers_at = 64 + body.len() as u64;
    let count = sections.len() as u16 + 2;
    let mut binary = Vec::new();
    binary.extend_from_slice(b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0");
    binary.extend_from_slice(&2u16.to_le_bytes());
    binary.extend_from_slice(&62u16.to_le_bytes());
    binary.extend_from_slice(&1u32.to_le_bytes());
    binary.extend_from_slice(&0u64.to_le_bytes());
    binary.extend_from_slice(&0u64.to_le_bytes());
    binary.extend_from_slice(&section_headers_at.to_le_bytes());
    binary.extend_from_slice(&0u32.to_le_bytes());
    binary.extend_from_slice(&64u16.to_le_bytes());
    binary.extend_from_slice(&0u16.to_le_bytes());
    binary.extend_from_slice(&0u16.to_le_bytes());
    binary.extend_from_slice(&64u16.to_le_bytes());
    binary.extend_from_slice(&count.to_le_bytes());
    binary.extend_from_slice(&(count - 1).to_le_bytes());
    binary.extend_from_slice(&body);
    binary.extend_from_slice(&[0u8; 64]);
    for (index, (offset, size)) in placed.iter().enumerate() {
        let kind: u32 = if index == placed.len() - 1 { 3 } else { 1 };
        binary.extend_from_slice(&name_offsets[index].to_le_bytes());
        binary.extend_from_slice(&kind.to_le_bytes());
        binary.extend_from_slice(&0u64.to_le_bytes());
        binary.extend_from_slice(&0u64.to_le_bytes());
        binary.extend_from_slice(&offset.to_le_bytes());
        binary.extend_from_slice(&size.to_le_bytes());
        binary.extend_from_slice(&0u32.to_le_bytes());
        binary.extend_from_slice(&0u32.to_le_bytes());
        binary.extend_from_slice(&1u64.to_le_bytes());
        binary.extend_from_slice(&0u64.to_le_bytes());
    }
    binary
}

/// Go 1.18+'s `.go.buildinfo`: the magic, inline strings, the toolchain and the module info.
pub fn go_build_info(go_version: &str, module_info: &str) -> Vec<u8> {
    const START: [u8; 16] = *b"\x30\x77\xaf\x0c\x92\x74\x08\x02\x41\xe1\xc1\x07\xe6\xd6\x18\xe6";
    const END: [u8; 16] = *b"\xf9\x32\x43\x31\x86\x18\x20\x72\x00\x82\x42\x10\x41\x16\xd8\xf2";
    let mut section = b"\xff Go buildinf:".to_vec();
    section.extend_from_slice(&[8, 2]);
    section.resize(32, 0);
    let mut framed = START.to_vec();
    framed.extend_from_slice(module_info.as_bytes());
    framed.extend_from_slice(&END);
    for text in [go_version.as_bytes(), framed.as_slice()] {
        let mut length = text.len();
        while length >= 0x80 {
            section.push((length as u8 & 0x7f) | 0x80);
            length >>= 7;
        }
        section.push(length as u8);
        section.extend_from_slice(text);
    }
    section
}

/// `cargo auditable`'s `.dep-v0`: the dependency tree as zlib-compressed JSON.
pub fn rust_audit_data(json: &str) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), Compression::best());
    encoder
        .write_all(json.as_bytes())
        .expect("writing to memory");
    encoder.finish().expect("finishing the zlib stream")
}

/// A jar holding `entries`, deflated as `jar` would write them.
pub fn jar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for (name, contents) in entries {
        writer
            .start_file(*name, options)
            .expect("starting a zip entry");
        writer.write_all(contents).expect("writing to memory");
    }
    writer.finish().expect("finishing the jar").into_inner()
}

pub fn pom_properties(group: &str, artifact: &str, version: &str) -> String {
    format!("#Generated by Maven\ngroupId={group}\nartifactId={artifact}\nversion={version}\n")
}

/// An RPM header blob carrying string tags, as rpm writes into `Packages`.
pub fn rpm_header(tags: &[(u32, &str)]) -> Vec<u8> {
    const STRING: u32 = 6;
    let mut data = Vec::new();
    let mut index = Vec::new();
    for (tag, value) in tags {
        index.extend_from_slice(&tag.to_be_bytes());
        index.extend_from_slice(&STRING.to_be_bytes());
        index.extend_from_slice(&(data.len() as u32).to_be_bytes());
        index.extend_from_slice(&1u32.to_be_bytes());
        data.extend_from_slice(value.as_bytes());
        data.push(0);
    }
    let mut blob = Vec::new();
    blob.extend_from_slice(&(tags.len() as u32).to_be_bytes());
    blob.extend_from_slice(&(data.len() as u32).to_be_bytes());
    blob.extend_from_slice(&index);
    blob.extend_from_slice(&data);
    blob
}

/// An `rpmdb.sqlite` holding one header blob per package.
pub fn rpmdb_sqlite(headers: &[Vec<u8>]) -> Vec<u8> {
    let directory = tempfile::tempdir().expect("a temporary directory");
    let path = directory.path().join("rpmdb.sqlite");
    let connection = rusqlite::Connection::open(&path).expect("a new database");
    connection
        .execute_batch(
            "PRAGMA journal_mode = DELETE;
             CREATE TABLE Packages (hnum INTEGER PRIMARY KEY AUTOINCREMENT, blob BLOB NOT NULL);",
        )
        .expect("the Packages table");
    for header in headers {
        connection
            .execute("INSERT INTO Packages (blob) VALUES (?1)", [header])
            .expect("a header row");
    }
    drop(connection);
    std::fs::read(path).expect("the database file")
}

/// A referrer manifest attaching `document`, of `media_type`, to `subject`, as a publisher pushes
/// a supplied SBOM, its empty config held in `store`.
pub fn referrer_manifest(
    store: &MemoryStore,
    subject: &Digest,
    document: &Digest,
    media_type: &str,
) -> Vec<u8> {
    let config = store.hold_manifest(b"{}".to_vec());
    serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": IMAGE_MANIFEST,
        "artifactType": media_type,
        "config": {
            "mediaType": "application/vnd.oci.empty.v1+json",
            "digest": config.to_string(),
            "size": 2,
        },
        "layers": [{ "mediaType": media_type, "digest": document.to_string(), "size": 1 }],
        "subject": { "mediaType": IMAGE_MANIFEST, "digest": subject.to_string(), "size": 1 },
    }))
    .expect("a JSON manifest")
}

/// Holds every artefact as one media type, as none, or cannot be read.
pub enum Held {
    As(&'static str),
    Nowhere,
    Unreadable,
}

impl HeldMediaTypes for Held {
    async fn media_types_of(&self, _: &Digest) -> Result<Vec<String>, PlacementsError> {
        match self {
            Held::As(media_type) => Ok(vec![(*media_type).to_owned()]),
            Held::Nowhere => Ok(Vec::new()),
            Held::Unreadable => Err(PlacementsError("down".into())),
        }
    }
}
