use std::time::Duration;

use vauban_storage::contract::{BlobUploads, UploadError, UploadId};

use super::port::{Manifests, ManifestsError};

/// How long an upload may go without receiving bytes before it is cancelled.
pub const UPLOAD_IDLE_LIMIT: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Debug, thiserror::Error)]
pub enum IdleUploadsError {
    #[error(transparent)]
    Manifests(#[from] ManifestsError),
    #[error(transparent)]
    Uploads(#[from] UploadError),
}

/// Cancels every upload left idle past [`UPLOAD_IDLE_LIMIT`], its stored parts and its record;
/// answers the ones it cancelled.
pub async fn expire_idle_uploads(
    manifests: &impl Manifests,
    uploads: &impl BlobUploads,
) -> Result<Vec<UploadId>, IdleUploadsError> {
    let idle = manifests.idle_uploads(UPLOAD_IDLE_LIMIT).await?;
    for upload in &idle {
        match uploads.cancel(*upload).await {
            Ok(()) | Err(UploadError::UnknownUpload) => {}
            Err(error) => return Err(error.into()),
        }
        manifests.end_upload(*upload).await?;
    }
    Ok(idle)
}
