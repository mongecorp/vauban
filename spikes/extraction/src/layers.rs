//! Layer mechanics: tar traversal in order, whiteouts, and §8.3 T1's hard limits. Only the
//! package databases are kept, in memory — nothing from a layer is ever written to disk.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::io::{self, Read};
use std::time::Instant;

use crate::extract::Limits;

#[derive(Debug, thiserror::Error)]
pub enum LayerError {
    #[error("layer {layer}: {limit} exceeded")]
    LimitExceeded { layer: usize, limit: &'static str },
    #[error("layer {layer}: entry escapes the root: {path}")]
    PathTraversal { layer: usize, path: String },
    #[error("layer {layer}: unreadable archive: {source}")]
    Unreadable { layer: usize, source: io::Error },
}

/// The files a package database lives in, keyed by normalised path, with the layer that wrote it.
#[derive(Debug, Default)]
pub struct Filesystem {
    files: BTreeMap<String, (usize, Vec<u8>)>,
}

impl Filesystem {
    pub fn get(&self, path: &str) -> Option<&[u8]> {
        self.files
            .get(path)
            .map(|(_, contents)| contents.as_slice())
    }

    pub fn under<'a>(&'a self, directory: &'a str) -> impl Iterator<Item = (&'a str, &'a [u8])> {
        self.files
            .range(directory.to_owned()..)
            .take_while(move |(path, _)| path.starts_with(directory))
            .map(|(path, (_, contents))| (path.as_str(), contents.as_slice()))
    }

    /// A whiteout hides what lower layers wrote at the path and beneath it.
    fn remove_from_lower(&mut self, path: &str, layer: usize) {
        let below = format!("{path}/");
        self.files.retain(|candidate, (written_by, _)| {
            *written_by == layer || (candidate != path && !candidate.starts_with(&below))
        });
    }
}

pub fn is_package_database(path: &str) -> bool {
    const DATABASES: [&str; 4] = [
        "var/lib/dpkg/status",
        "lib/apk/db/installed",
        "usr/lib/apk/db/installed",
        "usr/lib/sysimage/rpm/",
    ];
    path.starts_with("var/lib/dpkg/status.d/")
        || path.starts_with("var/lib/rpm/")
        || DATABASES.iter().any(|database| {
            path == *database || (database.ends_with('/') && path.starts_with(database))
        })
}

/// Inflates by magic number: gzip, zstd, or an uncompressed tar.
fn decompress<'a>(layer: &'a [u8]) -> io::Result<Box<dyn Read + 'a>> {
    match layer {
        [0x1f, 0x8b, ..] => Ok(Box::new(flate2::read::GzDecoder::new(layer))),
        [0x28, 0xb5, 0x2f, 0xfd, ..] => Ok(Box::new(zstd::stream::read::Decoder::new(layer)?)),
        _ => Ok(Box::new(layer)),
    }
}

/// Counts inflated bytes and fails the read once the budget is spent, so a bomb is never inflated.
struct Bounded<'a, R> {
    inner: R,
    remaining: u64,
    is_exhausted: &'a Cell<bool>,
}

impl<R: Read> Read for Bounded<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            self.is_exhausted.set(true);
            return Err(io::Error::other("inflated size limit"));
        }
        let allowed = buffer
            .len()
            .min(self.remaining.min(usize::MAX as u64) as usize);
        let read = self.inner.read(&mut buffer[..allowed])?;
        self.remaining -= read as u64;
        Ok(read)
    }
}

pub fn apply<'a>(
    layers: impl IntoIterator<Item = &'a [u8]>,
    limits: &Limits,
) -> Result<Filesystem, LayerError> {
    let started = Instant::now();
    let mut filesystem = Filesystem::default();
    let mut entries = 0usize;
    for (index, layer) in layers.into_iter().enumerate() {
        let is_exhausted = Cell::new(false);
        let unreadable = |source: io::Error| match is_exhausted.get() {
            true => LayerError::LimitExceeded {
                layer: index,
                limit: "inflated size",
            },
            false => LayerError::Unreadable {
                layer: index,
                source,
            },
        };
        let reader = Bounded {
            inner: decompress(layer).map_err(unreadable)?,
            remaining: limits.inflated_bytes,
            is_exhausted: &is_exhausted,
        };
        let mut archive = tar::Archive::new(reader);
        for entry in archive.entries().map_err(unreadable)? {
            let mut entry = entry.map_err(unreadable)?;
            entries += 1;
            if entries > limits.entries {
                return Err(LayerError::LimitExceeded {
                    layer: index,
                    limit: "entry count",
                });
            }
            if started.elapsed() > limits.duration {
                return Err(LayerError::LimitExceeded {
                    layer: index,
                    limit: "duration",
                });
            }
            let raw = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
            let path = normalise(&raw).ok_or(LayerError::PathTraversal {
                layer: index,
                path: raw.clone(),
            })?;
            if path.split('/').count() > limits.path_depth {
                return Err(LayerError::LimitExceeded {
                    layer: index,
                    limit: "path depth",
                });
            }
            let (directory, name) = path.rsplit_once('/').unwrap_or(("", path.as_str()));
            if name == ".wh..wh..opq" {
                filesystem.remove_from_lower(directory, index);
                continue;
            }
            if let Some(hidden) = name.strip_prefix(".wh.") {
                let hidden = if directory.is_empty() {
                    hidden.to_owned()
                } else {
                    format!("{directory}/{hidden}")
                };
                filesystem.remove_from_lower(&hidden, index);
                continue;
            }
            if entry.header().entry_type().is_dir() {
                continue;
            }
            filesystem.remove_from_lower(&path, index);
            if entry.header().entry_type().is_file() && is_package_database(&path) {
                if entry.size() > limits.database_bytes {
                    return Err(LayerError::LimitExceeded {
                        layer: index,
                        limit: "package database size",
                    });
                }
                let mut contents = Vec::with_capacity(entry.size() as usize);
                entry.read_to_end(&mut contents).map_err(unreadable)?;
                filesystem.files.insert(path, (index, contents));
            }
        }
    }
    Ok(filesystem)
}

/// Resolves `.` and `..` lexically; `None` when the path would climb above the root.
fn normalise(path: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    Some(parts.join("/"))
}
