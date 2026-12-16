use std::collections::HashMap;
use std::future::Future;

use crate::{IdentityError, PrincipalId};

/// *What is this principal called?*: the name each signs in with, now.
pub trait PrincipalNames: Send + Sync {
    /// The name of each of `principals` that still exists; none for one that does not.
    fn names(
        &self,
        principals: &[PrincipalId],
    ) -> impl Future<Output = Result<HashMap<PrincipalId, String>, IdentityError>> + Send;
}
