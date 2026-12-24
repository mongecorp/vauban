//! A mirror bundle on disk, laid out as OSV publishes its data: `<ecosystem>/all.zip`.

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

use zip::read::read_zipfile_from_stream;
use zip::result::ZipResult;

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
            archive: Some(BufReader::new(file)),
        }))
    }
}

/// An archive read from its first entry to its last, never by its index: one of a million entries
/// takes hundreds of megabytes in memory.
struct ArchiveBatches {
    feed: String,
    /// None once read whole, or once unreadable.
    archive: Option<BufReader<File>>,
}

impl Iterator for ArchiveBatches {
    type Item = Result<Vec<Vec<u8>>, FeedError>;

    fn next(&mut self) -> Option<Self::Item> {
        let archive = self.archive.as_mut()?;
        let mut batch = Vec::new();
        let mut weight = 0;
        while batch.len() < BATCH && weight < BATCH_WEIGHT {
            match next_record(archive) {
                Ok(Some(record)) => {
                    weight += record.len();
                    batch.push(record);
                }
                Ok(None) => {
                    self.archive = None;
                    break;
                }
                Err(error) => {
                    self.archive = None;
                    return Some(Err(FeedError::Unreadable {
                        feed: self.feed.clone(),
                        reason: error.to_string(),
                    }));
                }
            }
        }
        (!batch.is_empty()).then_some(Ok(batch))
    }
}

/// The next record of `archive`; none once the index that follows the last begins.
fn next_record(archive: &mut BufReader<File>) -> ZipResult<Option<Vec<u8>>> {
    let Some(mut entry) = read_zipfile_from_stream(archive)? else {
        return Ok(None);
    };
    let mut record = Vec::new();
    entry.read_to_end(&mut record)?;
    Ok(Some(record))
}
