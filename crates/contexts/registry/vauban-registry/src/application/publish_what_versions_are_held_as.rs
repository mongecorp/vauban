//! `vauban maintain` publishes, once, the package every held version is held as.

use time::{Duration, OffsetDateTime};

use super::port::{PackageVersions, PackageVersionsError};

/// How long after one batch the next is due: longer than `work` takes over one, so what is pushed
/// meanwhile goes between them.
const BETWEEN_BATCHES: Duration = Duration::seconds(5);

/// Publishes, `batch` versions at a time, the package each held version not yet published so is
/// held as, the first due `now`; how many it published.
pub async fn publish_what_versions_are_held_as(
    versions: &impl PackageVersions,
    batch: u64,
    now: OffsetDateTime,
) -> Result<u64, PackageVersionsError> {
    let mut published = 0;
    let mut due = now;
    loop {
        let next = versions.publish_held_as(batch, due).await?;
        published += next;
        if next < batch {
            return Ok(published);
        }
        due += BETWEEN_BATCHES;
    }
}
