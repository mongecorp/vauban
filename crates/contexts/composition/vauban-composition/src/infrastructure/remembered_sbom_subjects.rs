//! The image an SBOM pushed as a referrer is about, read from its manifest the first time it is
//! asked and kept for every time after.

use vauban_storage::contract::Digest;

use crate::application::port::{ManifestError, Recognised, RecognisedSboms, SbomReferrers};
use crate::contract::{ReadModelError, SuppliedSbomSubjects};

pub struct RememberedSbomSubjects<M, R> {
    referrers: M,
    recognised: R,
}

impl<M, R> RememberedSbomSubjects<M, R> {
    pub fn new(referrers: M, recognised: R) -> Self {
        Self {
            referrers,
            recognised,
        }
    }
}

impl<M: SbomReferrers, R: RecognisedSboms> SuppliedSbomSubjects for RememberedSbomSubjects<M, R> {
    async fn subject_of(&self, manifest: &Digest) -> Result<Option<Digest>, ReadModelError> {
        if let Some(recognised) = self.recognised.recognised(manifest).await? {
            return Ok(subject(recognised));
        }
        let subject = match self.referrers.sbom_subject(manifest).await {
            Ok(subject) => subject,
            Err(ManifestError::Missing(_)) => return Ok(None),
            Err(error) => return Err(ReadModelError(Box::new(error))),
        };
        let recognised = subject
            .clone()
            .map_or(Recognised::NotAnSbom, Recognised::SbomOf);
        self.recognised
            .recognise(manifest, &recognised)
            .await
            .map_err(|error| ReadModelError(Box::new(error)))?;
        Ok(subject)
    }
}

fn subject(recognised: Recognised) -> Option<Digest> {
    match recognised {
        Recognised::SbomOf(subject) => Some(subject),
        Recognised::NotAnSbom => None,
    }
}
