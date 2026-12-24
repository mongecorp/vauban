//! A mirror bundle on disk, laid out as OSV publishes its data: `<ecosystem>/all.zip`.

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

use zip::ZipArchive;
use zip::read::read_zipfile_from_stream;
use zip::result::{ZipError, ZipResult};

use crate::application::port::{Batches, FeedError, FeedSource};

const BATCH: usize = 1_000;

/// How many bytes of records end a batch: one record alone may weigh several million.
const BATCH_WEIGHT: usize = 8_000_000;

pub struct MirrorBundle {
    root: PathBuf,
}

impl MirrorBundle {
    pub fn new(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
        }
    }
}

impl FeedSource for MirrorBundle {
    fn records(&self, feed: &str) -> Result<Batches<'_>, FeedError> {
        let unreadable = |reason: String| FeedError::Unreadable {
            feed: feed.to_owned(),
            reason,
        };
        let path = self.root.join(feed).join("all.zip");
        let file = File::open(&path)
            .map_err(|error| unreadable(format!("{}: {error}", path.display())))?;
        Ok(Box::new(ArchiveBatches {
            feed: feed.to_owned(),
            reading: Some(Reading::Through(BufReader::new(file))),
        }))
    }
}

struct ArchiveBatches {
    feed: String,
    /// None once read whole, or once unreadable.
    reading: Option<Reading>,
}

enum Reading {
    /// From its first entry to its last: its index, of a million entries, takes hundreds of
    /// megabytes in memory.
    Through(BufReader<File>),
    /// By its index, for an archive that gives the size of an entry only after it.
    ByIndex {
        archive: ZipArchive<File>,
        next: usize,
    },
}

impl Iterator for ArchiveBatches {
    type Item = Result<Vec<Vec<u8>>, FeedError>;

    fn next(&mut self) -> Option<Self::Item> {
        let mut reading = self.reading.take()?;
        let mut batch = Vec::new();
        let mut weight = 0;
        while batch.len() < BATCH && weight < BATCH_WEIGHT {
            match reading.next_record() {
                Ok(Some(record)) => {
                    weight += record.len();
                    batch.push(record);
                }
                Ok(None) => return (!batch.is_empty()).then_some(Ok(batch)),
                Err(error) => {
                    reading = match reading.by_index_instead(error) {
                        Ok(by_index) => by_index,
                        Err(error) => return Some(Err(self.unreadable(&error))),
                    };
                }
            }
        }
        self.reading = Some(reading);
        Some(Ok(batch))
    }
}

impl ArchiveBatches {
    fn unreadable(&self, error: &ZipError) -> FeedError {
        FeedError::Unreadable {
            feed: self.feed.clone(),
            reason: error.to_string(),
        }
    }
}

impl Reading {
    /// None once every record is read.
    fn next_record(&mut self) -> ZipResult<Option<Vec<u8>>> {
        let mut record = Vec::new();
        match self {
            Self::Through(archive) => {
                let Some(mut entry) = read_zipfile_from_stream(archive)? else {
                    return Ok(None);
                };
                entry.read_to_end(&mut record)?;
            }
            Self::ByIndex { archive, next } => {
                if *next >= archive.len() {
                    return Ok(None);
                }
                archive.by_index(*next)?.read_to_end(&mut record)?;
                *next += 1;
            }
        }
        Ok(Some(record))
    }

    /// The archive read by its index, from its first entry again, where `error` says it cannot be
    /// read through; or `error`.
    fn by_index_instead(self, error: ZipError) -> ZipResult<Self> {
        match (self, error) {
            (Self::Through(archive), ZipError::UnsupportedArchive(_)) => Ok(Self::ByIndex {
                archive: ZipArchive::new(archive.into_inner())?,
                next: 0,
            }),
            (_, error) => Err(error),
        }
    }
}
