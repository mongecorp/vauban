use tokio::io::{AsyncRead, AsyncReadExt};

use crate::contract::BlobStoreError;
use crate::contract::Digest;
use crate::domain::ContentVerifier;

/// Replaces `buffer` with up to `limit` bytes of `content`, hashing them; fewer means it ended.
pub(super) async fn read_up_to(
    content: &mut (impl AsyncRead + Unpin),
    verifier: &mut ContentVerifier,
    buffer: &mut Vec<u8>,
    limit: usize,
) -> Result<(), BlobStoreError> {
    buffer.clear();
    content
        .take(limit as u64)
        .read_to_end(buffer)
        .await
        .map_err(BlobStoreError::UnreadableContent)?;
    verifier.update(buffer);
    Ok(())
}

/// Reads `content` to the end without keeping it, and judges it against `digest`.
pub(super) async fn verify_without_storing(
    digest: &Digest,
    content: impl AsyncRead + Unpin,
) -> Result<(), BlobStoreError> {
    verify_the_rest(content, ContentVerifier::new(digest)).await
}

/// The same for what remains of content `verifier` has read the start of.
pub(super) async fn verify_the_rest(
    mut content: impl AsyncRead + Unpin,
    mut verifier: ContentVerifier,
) -> Result<(), BlobStoreError> {
    const CHUNK: usize = 64 * 1024;
    let mut buffer = Vec::with_capacity(CHUNK);
    loop {
        read_up_to(&mut content, &mut verifier, &mut buffer, CHUNK).await?;
        if buffer.is_empty() {
            return Ok(verifier.finish()?);
        }
    }
}
