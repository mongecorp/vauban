//! The outbox handler after which an upstream is asked again what is attached to an image.

use serde::Deserialize;
use serde_json::Value;
use vauban_outbox::{Failure, Handler, Handling};
use vauban_storage::contract::{BlobStore, Digest};

use super::http::RemoteFetches;
use crate::application::port::{Manifests, Repositories};
use crate::contract::AttachmentsWanted;
use crate::domain::RepositoryName;

pub struct AttachmentsWantedHandler<R, M, S>(pub RemoteFetches<R, M, S>);

impl<R, M, S> Handler for AttachmentsWantedHandler<R, M, S>
where
    R: Repositories + 'static,
    M: Manifests + 'static,
    S: BlobStore + 'static,
{
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let wanted = AttachmentsWanted::deserialize(payload).map_err(|error| {
                Failure::new(format!("not a registry.attachments_wanted event: {error}"))
            })?;
            let repository: RepositoryName = wanted
                .repository
                .parse()
                .map_err(|error| Failure::new(format!("{error}")))?;
            let digest: Digest = wanted
                .digest
                .parse()
                .map_err(|error| Failure::new(format!("{error}")))?;
            let asked = self.0.ask_again(&repository, &digest).await;
            asked.map_err(|error| Failure::new(error.to_string()))
        })
    }
}
