//! Uploads staged as objects under `uploads/<id>/`: a marker, then one object per piece, named by offset.

use aws_sdk_s3::primitives::ByteStream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;

use super::{PART_SIZE, S3BlobStore, unavailable, unavailable_because};
use crate::contract::{
    BlobStore, BlobStoreError, BlobUploads, Digest, Stored, UploadError, UploadId,
};

const STARTED: &str = "started";
/// How far reading the staged pieces back may run ahead of writing them.
const ASSEMBLED_AHEAD: usize = 64 * 1024;

struct Piece {
    key: String,
    offset: u64,
    size: u64,
}

impl S3BlobStore {
    fn upload_prefix(upload: UploadId) -> String {
        format!("uploads/{upload}/")
    }

    async fn put_staged(&self, key: String, content: Vec<u8>) -> Result<(), UploadError> {
        self.client
            .put_object()
            .bucket(&self.bucket)
            .key(key)
            .body(ByteStream::from(content))
            .send()
            .await
            .map_err(unavailable)?;
        Ok(())
    }

    /// The upload's objects, marker first then pieces in order; unknown if there are none.
    async fn staged(&self, upload: UploadId) -> Result<(String, Vec<Piece>), UploadError> {
        let prefix = Self::upload_prefix(upload);
        let mut objects = Vec::new();
        let mut pages = self
            .client
            .list_objects_v2()
            .bucket(&self.bucket)
            .prefix(&prefix)
            .into_paginator()
            .send();
        while let Some(page) = pages.next().await {
            objects.extend(page.map_err(unavailable)?.contents.unwrap_or_default());
        }
        let marker = format!("{prefix}{STARTED}");
        if !objects
            .iter()
            .any(|object| object.key() == Some(marker.as_str()))
        {
            return Err(UploadError::UnknownUpload);
        }
        let mut pieces: Vec<Piece> = objects
            .iter()
            .filter_map(|object| {
                let key = object.key()?;
                let offset = key.strip_prefix(&prefix)?.parse().ok()?;
                let size = u64::try_from(object.size()?).ok()?;
                Some(Piece {
                    key: key.to_owned(),
                    offset,
                    size,
                })
            })
            .collect();
        pieces.sort_by_key(|piece| piece.offset);
        Ok((marker, pieces))
    }

    /// Streams the pieces, in order, into one reader; the task says whether every piece arrived.
    fn assembled(
        &self,
        pieces: &[Piece],
    ) -> (impl AsyncRead + Unpin + Send + use<>, JoinHandle<bool>) {
        let (mut writer, reader) = tokio::io::duplex(ASSEMBLED_AHEAD);
        let client = self.client.clone();
        let bucket = self.bucket.clone();
        let keys: Vec<String> = pieces.iter().map(|piece| piece.key.clone()).collect();
        let assembling = tokio::spawn(async move {
            for key in keys {
                let Ok(object) = client.get_object().bucket(&bucket).key(key).send().await else {
                    return false;
                };
                let mut body = object.body.into_async_read();
                if tokio::io::copy(&mut body, &mut writer).await.is_err() {
                    return false;
                }
            }
            writer.shutdown().await.is_ok()
        });
        (reader, assembling)
    }

    async fn discard(&self, marker: String, pieces: Vec<Piece>) -> Result<(), UploadError> {
        for key in pieces.into_iter().map(|piece| piece.key).chain([marker]) {
            self.client
                .delete_object()
                .bucket(&self.bucket)
                .key(key)
                .send()
                .await
                .map_err(unavailable)?;
        }
        Ok(())
    }
}

impl BlobUploads for S3BlobStore {
    async fn start(&self) -> Result<UploadId, UploadError> {
        let upload = UploadId::new();
        let marker = format!("{}{STARTED}", Self::upload_prefix(upload));
        self.put_staged(marker, Vec::new()).await?;
        Ok(upload)
    }

    async fn append(
        &self,
        upload: UploadId,
        offset: u64,
        mut content: impl AsyncRead + Unpin + Send,
    ) -> Result<u64, UploadError> {
        let expected = self.received(upload).await?;
        if offset != expected {
            return Err(UploadError::OutOfOrder { expected });
        }
        let mut received = expected;
        loop {
            let mut piece = Vec::new();
            (&mut content)
                .take(PART_SIZE as u64)
                .read_to_end(&mut piece)
                .await
                .map_err(BlobStoreError::UnreadableContent)?;
            if piece.is_empty() {
                return Ok(received);
            }
            let size = piece.len() as u64;
            let key = format!("{}{received:020}", Self::upload_prefix(upload));
            self.put_staged(key, piece).await?;
            received += size;
        }
    }

    async fn received(&self, upload: UploadId) -> Result<u64, UploadError> {
        let (_, pieces) = self.staged(upload).await?;
        Ok(pieces.iter().map(|piece| piece.size).sum())
    }

    async fn finish(&self, upload: UploadId, digest: &Digest) -> Result<Stored, UploadError> {
        let (marker, pieces) = self.staged(upload).await?;
        let (content, assembling) = self.assembled(&pieces);
        let stored = self.put(digest, content).await;
        if !assembling.await.unwrap_or(false) {
            return Err(unavailable_because("a staged piece could not be read back").into());
        }
        if matches!(stored, Ok(_) | Err(BlobStoreError::DigestMismatch(_))) {
            self.discard(marker, pieces).await?;
        }
        Ok(stored?)
    }

    async fn cancel(&self, upload: UploadId) -> Result<(), UploadError> {
        let (marker, pieces) = self.staged(upload).await?;
        self.discard(marker, pieces).await
    }
}
