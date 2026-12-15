use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::JudgedUpTo;

/// The outbox topic of [`PolicyPreviewPage`].
pub const POLICY_PREVIEW_PAGE: &str = "policy_preview.page";

/// A draft policy is being previewed: what the declared repositories hold after `after` is judged
/// under it next.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyPreviewPage {
    pub preview: Uuid,
    #[serde(default)]
    pub after: Option<JudgedUpTo>,
}
