//! The outbox handler for the registry's `repository.declared_itself`, after which what the
//! repository holds is judged under its own declaration.

use serde::Deserialize;
use serde_json::Value;
use vauban_outbox::{Failure, Handler, Handling};
use vauban_registry::contract::RepositoryDeclaredItself;

use crate::application::port::WaiverSet;

pub struct RepositoryDeclaredItselfHandler<W> {
    waivers: W,
}

impl<W> RepositoryDeclaredItselfHandler<W> {
    pub fn new(waivers: W) -> Self {
        Self { waivers }
    }
}

impl<W: WaiverSet> Handler for RepositoryDeclaredItselfHandler<W> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let declared = RepositoryDeclaredItself::deserialize(payload).map_err(|error| {
                Failure::new(format!("not a repository.declared_itself event: {error}"))
            })?;
            let version = self
                .waivers
                .renew()
                .await
                .map_err(|failure| Failure::new(failure.to_string()))?;
            tracing::info!(
                repository = declared.repository,
                version,
                "waivers in force read again for a repository declared itself"
            );
            Ok(())
        })
    }
}
