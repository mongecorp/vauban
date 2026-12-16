/// The packaging world an artefact belongs to: a facet, never a branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ecosystem {
    Oci,
}

impl Ecosystem {
    /// Its name, as a declaration and the API spell it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Oci => "oci",
        }
    }
}

impl std::str::FromStr for Ecosystem {
    type Err = UnknownEcosystem;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name {
            "oci" => Ok(Self::Oci),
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
        assert_eq!(Ecosystem::Oci.as_str(), "oci");
    }

    #[test]
    fn reads_an_ecosystem_from_its_name() {
        assert_eq!("oci".parse::<Ecosystem>(), Ok(Ecosystem::Oci));
    }

    #[test]
    fn refuses_a_name_no_ecosystem_answers_to() {
        assert_eq!(
            "maven".parse::<Ecosystem>(),
            Err(UnknownEcosystem("maven".to_owned()))
        );
    }
}
