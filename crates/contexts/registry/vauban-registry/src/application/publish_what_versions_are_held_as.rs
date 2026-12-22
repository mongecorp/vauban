//! `vauban maintain` publishes, once, the package every held version is held as.

use super::port::{PackageVersions, PackageVersionsError};

/// Publishes, `batch` versions at a time, the package each held version not yet published so is
/// held as; how many it published.
pub async fn publish_what_versions_are_held_as(
    versions: &impl PackageVersions,
    batch: u64,
) -> Result<u64, PackageVersionsError> {
    let mut published = 0;
    loop {
        let next = versions.publish_held_as(batch).await?;
        published += next;
        if next < batch {
            return Ok(published);
        }
    }
}
