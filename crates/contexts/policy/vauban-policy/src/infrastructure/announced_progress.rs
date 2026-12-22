use std::sync::Arc;

use vauban_outbox::Announcements;
use vauban_storage::contract::Digest;

use crate::application::port::EvaluationProgress;

/// Each step of an evaluation is a delivery about the artefact, announced once it is settled.
pub struct AnnouncedProgress(pub Arc<Announcements>);

impl EvaluationProgress for AnnouncedProgress {
    fn next(&self, digest: &Digest) -> impl Future<Output = ()> + Send + 'static {
        let mut announced = self.0.about(&digest.to_string());
        async move { announced.look().await }
    }
}
