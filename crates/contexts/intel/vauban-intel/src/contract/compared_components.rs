use std::future::Future;

use super::FindingsUnavailable;

/// How many of an artefact's components were not compared with any advisory.
pub trait ComparedComponents: Send + Sync {
    /// None where no component is recorded of the artefact.
    fn comparison(
        &self,
        digest: &str,
    ) -> impl Future<Output = Result<Option<Comparison>, FindingsUnavailable>> + Send;
}

/// How many components an artefact holds, and how many of them were not compared with any advisory:
/// the install holds none for their ecosystem, or for their distribution's release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comparison {
    pub components: u64,
    pub uncompared: u64,
    /// What those come from, as people name it (`Ubuntu`, `Go`, `Debian 7`), where Vauban knows a
    /// name for it.
    pub uncompared_systems: Vec<String>,
}
