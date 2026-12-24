use std::future::Future;

use vauban_storage::contract::Digest;

/// A document to list among an artefact's referrers, typed by `artifact_type`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferrerDocument {
    pub repository: String,
    pub subject: Digest,
    pub artifact_type: String,
    pub media_type: String,
    pub content: Vec<u8>,
    /// The name a client saves the content under.
    pub file_name: String,
}

/// Pushes a document as a referrer of an artefact, as Vauban itself and exactly as an OCI client
/// would; attaching the same document again changes nothing. Answers the referrer's digest.
pub trait AttachReferrer: Send + Sync {
    fn attach(
        &self,
        document: &ReferrerDocument,
    ) -> impl Future<Output = Result<Digest, AttachError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum AttachError {
    #[error("`{0}` is not a repository name")]
    NotARepository(String),
    #[error("the repository does not hold {0}")]
    SubjectNotHeld(Digest),
    #[error("the repository holds {0}, but the store has lost its manifest")]
    SubjectIncomplete(Digest),
    #[error("the referrer would take its repository past its quota")]
    QuotaExceeded,
    #[error("the registry is unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}
