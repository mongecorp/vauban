use std::time::SystemTime;

use vauban_identity_contract::PrincipalId;
use vauban_storage::contract::Digest;

/// One entry in a tag's history: the manifest it came to point at, when, and by whom.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagMove {
    pub digest: Digest,
    pub moved_at: SystemTime,
    /// The principal whose push moved it; none for a move recorded before principals existed.
    pub moved_by: Option<PrincipalId>,
}
