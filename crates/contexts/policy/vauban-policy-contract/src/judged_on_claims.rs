use std::future::Future;

/// An artefact as one repository holds it, by the repository's name and the artefact's digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JudgedOnClaims {
    pub repository: String,
    pub digest: String,
}

/// The artefacts whose latest verdict in a repository was judged on the SBOM their publisher signed.
pub trait ArtefactsJudgedOnClaims: Send + Sync {
    fn judged_on_claims(
        &self,
    ) -> impl Future<Output = Result<Vec<JudgedOnClaims>, JudgedOnClaimsUnavailable>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the artefacts judged on claims are unavailable: {0}")]
pub struct JudgedOnClaimsUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);
