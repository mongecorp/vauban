use std::time::Duration;

use vauban_policy_contract::{Refusal, RefusalKind};
use vauban_storage::contract::Digest;

use super::port::Manifests;
use crate::domain::RepositoryName;

/// How long an upstream is left alone about an image once it was to be asked again.
pub const ASKED_AGAIN_AFTER: Duration = Duration::from_secs(600);

/// Has the upstream asked again what is attached to `digest`, held in `holder`, when it was refused
/// for want of it; failing to ask never changes the refusal.
pub async fn want_attachments(
    manifests: &impl Manifests,
    holder: &RepositoryName,
    digest: &Digest,
    refusal: &Refusal,
) {
    if refusal.kind != RefusalKind::Unattested {
        return;
    }
    let asked = manifests.want_attachments(holder, digest, ASKED_AGAIN_AFTER);
    if let Err(error) = asked.await {
        tracing::warn!(%error, %holder, %digest, "an upstream could not be had asked again");
    }
}
