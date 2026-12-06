use std::future::Future;

/// Which artefacts contain a component, read across every artefact composition recorded (VFR-10).
pub trait Lineage: Send + Sync {
    /// The placements of the component a purl names, without a version of every version of its
    /// package, in order, up to `limit` of them after `after`. Qualifiers the purl leaves out
    /// match any.
    fn containing(
        &self,
        purl: &str,
        after: Option<&Placement>,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<Placement>, LineageError>> + Send;
}

/// A component found at a path of an artefact: one per path, never merged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placement {
    pub artefact: String,
    pub component: String,
    pub path: String,
}

#[derive(Debug, thiserror::Error)]
pub enum LineageError {
    #[error("not a package url: {0}")]
    NotAPurl(String),
    #[error("the lineage is unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}
