//! Layers built in memory, so hostile and corrupt inputs are written by the test itself, and a
//! durable store that serves them through the storage context's published contract.
#![allow(dead_code)]

use std::collections::HashMap;
use std::io::Write;
use std::sync::Mutex;

use flate2::Compression;
use flate2::write::GzEncoder;
use tokio::io::{AsyncRead, AsyncReadExt};
use vauban_storage::contract::{Blob, BlobContent, BlobStore, BlobStoreError, Digest, Stored};

pub const DPKG_STATUS: &str = "var/lib/dpkg/status";

pub enum Entry<'a> {
    File(&'a str, &'a [u8]),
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
            "digest": position_digest(999).to_string(),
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
