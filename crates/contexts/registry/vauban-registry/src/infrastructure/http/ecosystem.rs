use serde::Serialize;
use utoipa::ToSchema;
use vauban_ecosystem::contract::Ecosystem;

/// The packaging world an artefact or a repository belongs to.
#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum EcosystemView {
    Oci,
    Npm,
    Maven,
    Cargo,
}

impl From<Ecosystem> for EcosystemView {
    fn from(ecosystem: Ecosystem) -> Self {
        match ecosystem {
            Ecosystem::Oci => Self::Oci,
            Ecosystem::Npm => Self::Npm,
            Ecosystem::Maven => Self::Maven,
            Ecosystem::Cargo => Self::Cargo,
        }
    }
}
