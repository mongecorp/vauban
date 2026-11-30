use std::time::SystemTime;

use vauban_storage::contract::Digest;

/// One entry in a tag's history: the manifest it came to point at, and when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagMove {
    pub digest: Digest,
    pub moved_at: SystemTime,
}
