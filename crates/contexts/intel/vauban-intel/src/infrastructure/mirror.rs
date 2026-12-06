//! A mirror bundle on disk, laid out as OSV publishes its data: `<ecosystem>/all.zip`.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use zip::ZipArchive;

use crate::application::port::{Batches, FeedError, FeedSource};

const BATCH: usize = 1_000;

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
        let archive = ZipArchive::new(file).map_err(|error| unreadable(error.to_string()))?;
        Ok(Box::new(ArchiveBatches {
            feed: feed.to_owned(),
            archive,
            next: 0,
        }))
    }
}

struct ArchiveBatches {
    feed: String,
    archive: ZipArchive<File>,
    next: usize,
}

impl Iterator for ArchiveBatches {
    type Item = Result<Vec<Vec<u8>>, FeedError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.next >= self.archive.len() {
            return None;
        }
        let end = (self.next + BATCH).min(self.archive.len());
        let batch = (self.next..end).map(|index| self.record(index)).collect();
        self.next = end;
        Some(batch)
    }
}

impl ArchiveBatches {
    fn record(&mut self, index: usize) -> Result<Vec<u8>, FeedError> {
        let unreadable = |reason: String| FeedError::Unreadable {
            feed: self.feed.clone(),
            reason,
        };
        let mut entry = self
            .archive
            .by_index(index)
            .map_err(|error| unreadable(error.to_string()))?;
        let mut record = Vec::new();
        entry
            .read_to_end(&mut record)
            .map_err(|error| unreadable(error.to_string()))?;
        Ok(record)
    }
}
