use std::fmt;
use std::str::FromStr;

/// The name a principal gives one of its second factors, to tell it from the others: 1 to 64
/// characters once trimmed, none of them a control character.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactorName(String);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a factor's name is 1 to {MAXIMUM_LENGTH} characters, none of them a control character")]
pub struct InvalidFactorName;

const MAXIMUM_LENGTH: usize = 64;

impl FromStr for FactorName {
    type Err = InvalidFactorName;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let name = text.trim();
        let length = name.chars().count();
        if length == 0 || length > MAXIMUM_LENGTH || name.chars().any(char::is_control) {
            return Err(InvalidFactorName);
        }
        Ok(Self(name.to_owned()))
    }
}

impl fmt::Display for FactorName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_a_name_as_written() {
        assert_eq!(
            "Work YubiKey".parse::<FactorName>().unwrap().to_string(),
            "Work YubiKey"
        );
    }

    #[test]
    fn trims_the_spaces_around_a_name() {
        assert_eq!(
            "  Phone  ".parse::<FactorName>().unwrap().to_string(),
            "Phone"
        );
    }

    #[test]
    fn accepts_a_name_in_any_script() {
        assert!("Téléphone d’Élodie".parse::<FactorName>().is_ok());
    }

    #[test]
    fn refuses_an_empty_name() {
        assert_eq!("".parse::<FactorName>(), Err(InvalidFactorName));
    }

    #[test]
    fn refuses_a_name_of_spaces_only() {
        assert_eq!("   ".parse::<FactorName>(), Err(InvalidFactorName));
    }

    #[test]
    fn accepts_sixty_four_characters() {
        assert!("é".repeat(64).parse::<FactorName>().is_ok());
    }

    #[test]
    fn refuses_sixty_five_characters() {
        assert_eq!("é".repeat(65).parse::<FactorName>(), Err(InvalidFactorName));
    }

    #[test]
    fn refuses_a_control_character() {
        assert_eq!("Phone\nline".parse::<FactorName>(), Err(InvalidFactorName));
    }
}
