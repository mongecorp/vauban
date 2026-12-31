//! What an image holds is read within a time that follows its size, whatever it repeats.

use std::sync::Arc;
use std::time::{Duration, Instant};

use vauban_composition::application::port::ExtractComposition;
use vauban_composition::domain::{Extractor, TraversalLimits};
use vauban_composition::infrastructure::{StoredLayerTraversal, TemporaryRpmSqlite};

use crate::support::{DPKG_STATUS, Entry, MemoryStore, layer};

#[tokio::test]
async fn a_copyright_many_packages_share_is_read_once() {
    let status = "Package: a\nStatus: install ok installed\nVersion: 1\n\n".repeat(10_000);
    let copyright = format!(
        "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n\n{}",
        "Files: a\n\n".repeat(1 << 20)
    );
    let entries = [
        Entry::File(DPKG_STATUS, status.as_bytes()),
        Entry::File("usr/share/doc/a/copyright", copyright.as_bytes()),
    ];
    assert!(time_to_extract(&entries).await < Duration::from_secs(10));
}

#[tokio::test]
async fn an_executable_whose_sections_share_an_endless_name_is_read_in_time() {
    let executable = executable_sharing_a_name(60_000, 64 << 20);
    let entries = [Entry::Executable("server", &executable)];
    assert!(time_to_extract(&entries).await < Duration::from_secs(10));
}

async fn time_to_extract(entries: &[Entry<'_>]) -> Duration {
    let (store, digests) = MemoryStore::of(&[layer(entries)]);
    let extractor = Extractor::new(
        StoredLayerTraversal::new(Arc::new(store), TraversalLimits::default()),
        TemporaryRpmSqlite::default(),
    );
    let started = Instant::now();
    extractor
        .extract(&digests)
        .await
        .expect("the layer is in the store");
    started.elapsed()
}

/// A 64-bit ELF whose `sections` all point at the start of one name of `length` bytes.
fn executable_sharing_a_name(sections: u16, length: usize) -> Vec<u8> {
    const HEADER: usize = 64;
    let mut executable = vec![0u8; HEADER];
    executable[..6].copy_from_slice(b"\x7fELF\x02\x01");
    executable[0x28..0x30].copy_from_slice(&((HEADER + length) as u64).to_le_bytes());
    executable[0x3a..0x3c].copy_from_slice(&(HEADER as u16).to_le_bytes());
    executable[0x3c..0x3e].copy_from_slice(&sections.to_le_bytes());
    executable.resize(HEADER + length, b'a');
    let mut names = [0u8; HEADER];
    names[0x18..0x20].copy_from_slice(&(HEADER as u64).to_le_bytes());
    names[0x20..0x28].copy_from_slice(&(length as u64).to_le_bytes());
    executable.extend(names.repeat(sections.into()));
    executable
}
