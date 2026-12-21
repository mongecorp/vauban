use std::future::Future;

use vauban_identity_contract::Caller;

/// The declared repositories whose holdings a caller may read, by authority.
pub trait ReadableAuthorities: Send + Sync {
    fn readable(
        &self,
        caller: &Caller,
    ) -> impl Future<Output = Result<Vec<uuid::Uuid>, ReadableAuthoritiesUnavailable>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("which repositories a caller may read is unavailable: {0}")]
pub struct ReadableAuthoritiesUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);
