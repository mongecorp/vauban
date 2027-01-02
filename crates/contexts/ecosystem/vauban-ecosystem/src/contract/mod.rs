mod crate_name;

pub use crate_name::CrateName;

/// The packaging world an artefact belongs to: a facet, never a branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ecosystem {
    Oci,
    Npm,
    Maven,
    Cargo,
}

impl Ecosystem {
    /// Its name, as a declaration and the API spell it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Oci => "oci",
            Self::Npm => "npm",
            Self::Maven => "maven",
            Self::Cargo => "cargo",
        }
    }
}

impl std::str::FromStr for Ecosystem {
    type Err = UnknownEcosystem;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name {
            "oci" => Ok(Self::Oci),
            "npm" => Ok(Self::Npm),
            "maven" => Ok(Self::Maven),
            "cargo" => Ok(Self::Cargo),
            unknown => Err(UnknownEcosystem(unknown.to_owned())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("no ecosystem is named {0:?}")]
pub struct UnknownEcosystem(pub String);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_each_ecosystem_as_a_declaration_spells_it() {
        assert_eq!(
            (Ecosystem::Oci.as_str(), Ecosystem::Npm.as_str()),
            ("oci", "npm")
        );
    }

    #[test]
    fn reads_npm_from_its_name() {
        assert_eq!("npm".parse::<Ecosystem>(), Ok(Ecosystem::Npm));
    }

    #[test]
    fn reads_an_ecosystem_from_its_name() {
        assert_eq!("oci".parse::<Ecosystem>(), Ok(Ecosystem::Oci));
    }

    #[test]
    fn reads_maven_from_its_name() {
        assert_eq!("maven".parse::<Ecosystem>(), Ok(Ecosystem::Maven));
    }

    #[test]
    fn names_maven_as_a_declaration_spells_it() {
        assert_eq!(Ecosystem::Maven.as_str(), "maven");
    }

    #[test]
    fn reads_cargo_from_the_name_a_declaration_spells() {
        assert_eq!("cargo".parse::<Ecosystem>(), Ok(Ecosystem::Cargo));
        assert_eq!(Ecosystem::Cargo.as_str(), "cargo");
    }

    #[test]
    fn refuses_a_name_no_ecosystem_answers_to() {
        assert_eq!(
            "pypi".parse::<Ecosystem>(),
            Err(UnknownEcosystem("pypi".to_owned()))
        );
    }
}
