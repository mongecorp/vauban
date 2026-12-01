use std::fmt;
use std::str::FromStr;

/// The name a principal signs in with: unique within the install.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PrincipalName(String);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a principal name is 1 to {MAXIMUM_LENGTH} characters, none of them blank or a control")]
pub struct InvalidPrincipalName;

const MAXIMUM_LENGTH: usize = 64;

impl FromStr for PrincipalName {
    type Err = InvalidPrincipalName;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let is_valid = !text.is_empty()
            && text.chars().count() <= MAXIMUM_LENGTH
            && !text
                .chars()
                .any(|character| character.is_whitespace() || character.is_control());
        if !is_valid {
            return Err(InvalidPrincipalName);
        }
        Ok(Self(text.to_owned()))
    }
}

impl fmt::Display for PrincipalName {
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
            "alex.martin".parse::<PrincipalName>().unwrap().to_string(),
            "alex.martin"
        );
    }

    #[test]
    fn refuses_an_empty_name() {
        assert_eq!("".parse::<PrincipalName>(), Err(InvalidPrincipalName));
    }

    #[test]
    fn refuses_a_name_with_a_blank_or_a_control_character() {
        assert!("alex martin".parse::<PrincipalName>().is_err());
        assert!("alex\u{0}".parse::<PrincipalName>().is_err());
    }

    #[test]
    fn refuses_a_name_longer_than_sixty_four_characters() {
        assert!("a".repeat(64).parse::<PrincipalName>().is_ok());
        assert!("a".repeat(65).parse::<PrincipalName>().is_err());
    }
}
