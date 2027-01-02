//! Bytes held whole in memory, and their share of its budget, given back once they are dropped.

use bytes::Bytes;
use vauban_memory_budget::{MemoryBudget, Share};

use super::npm_upstream::bounded;
use crate::application::port::PackageUpstreamError;

struct Held {
    content: Vec<u8>,
    _share: Share,
}

impl AsRef<[u8]> for Held {
    fn as_ref(&self) -> &[u8] {
        &self.content
    }
}

pub(super) fn holding(content: Vec<u8>, share: Share) -> Bytes {
    Bytes::from_owner(Held {
        content,
        _share: share,
    })
}

/// The body of `answer`, of at most `most` bytes, read once it has its share of `memory` to be
/// stored.
pub(super) async fn read_within(
    memory: &MemoryBudget,
    answer: reqwest::Response,
    most: usize,
) -> Result<Bytes, PackageUpstreamError> {
    let limit = most.min(memory.largest_to_store());
    // One of unknown length may turn out as large as any.
    let bytes = answer.content_length().unwrap_or(limit as u64);
    if bytes > limit as u64 {
        return Err(PackageUpstreamError::TooLarge { bytes, limit });
    }
    let share = memory.share_to_store(bytes as usize).await?;
    Ok(holding(bounded(answer, limit).await?, share))
}
