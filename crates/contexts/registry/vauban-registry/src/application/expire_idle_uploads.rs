use std::time::Duration;

use vauban_storage::contract::{BlobUploads, UploadError, UploadId};

use super::port::{Manifests, ManifestsError};

/// How long an upload may go without receiving bytes before it is cancelled.
pub const UPLOAD_IDLE_LIMIT: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct IdleUploadsError(#[from] ManifestsError);

/// What one sweep of idle uploads did: the ones cancelled, and the ones the store could not cancel.
#[derive(Debug, Default)]
pub struct IdleSweep {
    pub cancelled: Vec<UploadId>,
    pub failures: Vec<(UploadId, UploadError)>,
}

/// Cancels every upload left idle past [`UPLOAD_IDLE_LIMIT`], its stored parts and its record; one
/// the store cannot cancel is kept for the next sweep, and the rest are swept all the same.
pub async fn expire_idle_uploads(
    manifests: &impl Manifests,
    uploads: &impl BlobUploads,
) -> Result<IdleSweep, IdleUploadsError> {
    let mut sweep = IdleSweep::default();
    for upload in manifests.idle_uploads(UPLOAD_IDLE_LIMIT).await? {
        match uploads.cancel(upload).await {
            Ok(()) | Err(UploadError::UnknownUpload) => {}
            Err(error) => {
                sweep.failures.push((upload, error));
                continue;
            }
        }
        manifests.end_upload(upload).await?;
        sweep.cancelled.push(upload);
    }
    Ok(sweep)
}
