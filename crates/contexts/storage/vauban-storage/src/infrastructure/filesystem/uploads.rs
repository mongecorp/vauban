//! Uploads staged as one file each, appended in order.

use std::io;

use tokio::fs::{self, File};
use tokio::io::AsyncRead;

use super::{FilesystemBlobStore, unavailable};
use crate::contract::{
    BlobStore, BlobStoreError, BlobUploads, Digest, Stored, UploadError, UploadId,
};

impl BlobUploads for FilesystemBlobStore {
    async fn start(&self) -> Result<UploadId, UploadError> {
        let upload = UploadId::new();
        File::create(self.upload_path(upload))
            .await
            .map_err(unavailable)?;
        Ok(upload)
    }

    async fn append(
        &self,
        upload: UploadId,
        offset: u64,
        mut content: impl AsyncRead + Unpin + Send,
    ) -> Result<u64, UploadError> {
        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(self.upload_path(upload))
            .await
            .map_err(upload_error)?;
        let expected = file.metadata().await.map_err(unavailable)?.len();
        if offset != expected {
            return Err(UploadError::OutOfOrder { expected });
        }
        let appended = tokio::io::copy(&mut content, &mut file)
            .await
            .map_err(BlobStoreError::UnreadableContent)?;
        file.sync_all().await.map_err(unavailable)?;
        Ok(expected + appended)
    }

    async fn received(&self, upload: UploadId) -> Result<u64, UploadError> {
        let metadata = fs::metadata(self.upload_path(upload))
            .await
            .map_err(upload_error)?;
        Ok(metadata.len())
    }

    async fn finish(&self, upload: UploadId, digest: &Digest) -> Result<Stored, UploadError> {
        let staged = File::open(self.upload_path(upload))
            .await
            .map_err(upload_error)?;
        let stored = self.put(digest, staged).await;
        if matches!(stored, Ok(_) | Err(BlobStoreError::DigestMismatch(_))) {
            self.cancel(upload).await?;
        }
        Ok(stored?)
    }

    async fn cancel(&self, upload: UploadId) -> Result<(), UploadError> {
        fs::remove_file(self.upload_path(upload))
            .await
            .map_err(upload_error)
    }
}

fn upload_error(error: io::Error) -> UploadError {
    match error.kind() {
        io::ErrorKind::NotFound => UploadError::UnknownUpload,
        _ => unavailable(error).into(),
    }
}
