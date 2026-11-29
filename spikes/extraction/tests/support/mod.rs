//! Builds layers in memory, so hostile and corrupt inputs are written by the test itself.
#![allow(dead_code)]

use std::io::Write;

use flate2::Compression;
use flate2::write::GzEncoder;

pub enum Entry<'a> {
    File(&'a str, &'a [u8]),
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

/// A gzip stream far larger inflated than on the wire: the decompression bomb of §8.3 T1.
pub fn bomb(inflated_bytes: u64) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    let mut header = tar::Header::new_gnu();
    header.set_size(inflated_bytes);
    header.set_mode(0o644);
    header.set_entry_type(tar::EntryType::Regular);
    header.set_path("var/tmp/padding").expect("a valid path");
    header.set_cksum();
    encoder
        .write_all(header.as_bytes())
        .expect("writing to memory");
    let zeros = vec![0u8; 1 << 20];
    for _ in 0..inflated_bytes / zeros.len() as u64 {
        encoder.write_all(&zeros).expect("writing to memory");
    }
    encoder.finish().expect("finishing the gzip stream")
}

pub const DPKG_STATUS: &str = "var/lib/dpkg/status";
