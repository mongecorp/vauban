use std::future::Future;

/// What enforcing policy on a repository would do, asked before it is enforced.
pub trait ImpactPreview: Send + Sync {
    /// What enforcing policy on the declared `repository` would refuse among what it holds now,
    /// judged as a pull would be; changes no verdict and no version.
    fn of_enforcing(
        &self,
        repository: &str,
    ) -> impl Future<Output = Result<Impact, PreviewUnavailable>> + Send;
}

/// How many artefacts a preview judged and what a pull would do with them. `pulled_recently`,
/// `released` and `neither` split `refused`, each refused artefact counted once, in that order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Impact {
    pub advisory_set: i64,
    pub judged: u64,
    pub refused: u64,
    pub refused_by_rule: Vec<RuleCount>,
    /// Served without a verdict, as a pull fails open.
    pub served_unevaluated: u64,
    /// Refused and pulled in the last seven days; none when the pulls could not be read.
    pub pulled_recently: Option<u64>,
    pub released: u64,
    pub neither: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleCount {
    pub rule: String,
    pub artefacts: u64,
}

#[derive(Debug, thiserror::Error)]
#[error("the impact of enforcing policy could not be read: {0}")]
pub struct PreviewUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);
