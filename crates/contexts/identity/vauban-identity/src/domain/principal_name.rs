use std::fmt;
use std::str::FromStr;

/// The name a principal signs in with: lowercase ASCII letters, digits, `.`, `_` and `-`,
/// starting with a letter or a digit, so no two names differ by case or by a look-alike.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PrincipalName(String);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "a principal name is 1 to {MAXIMUM_LENGTH} lowercase letters, digits, `.`, `_` or `-`, \
     starting with a letter or a digit"
)]
pub struct InvalidPrincipalName;

const MAXIMUM_LENGTH: usize = 64;

fn is_letter_or_digit(character: u8) -> bool {
    character.is_ascii_lowercase() || character.is_ascii_digit()
}

/// Whether `text` follows the rule every name in this context follows.
pub(super) fn is_a_name(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes
        .first()
        .is_some_and(|first| is_letter_or_digit(*first))
        && bytes.len() <= MAXIMUM_LENGTH
        && bytes
            .iter()
            .all(|character| is_letter_or_digit(*character) || b"._-".contains(character))
}

impl FromStr for PrincipalName {
    type Err = InvalidPrincipalName;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if !is_a_name(text) {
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
            "alex.martin_2-ops"
                .parse::<PrincipalName>()
                .unwrap()
                .to_string(),
            "alex.martin_2-ops"
        );
    }

    #[test]
    fn refuses_an_empty_name() {
        assert_eq!("".parse::<PrincipalName>(), Err(InvalidPrincipalName));
    }

    #[test]
    fn refuses_a_capital_so_two_names_never_differ_by_case_alone() {
        assert!("Alex".parse::<PrincipalName>().is_err());
    }

    #[test]
    fn refuses_a_look_alike_from_another_script() {
        assert!("\u{0430}lex".parse::<PrincipalName>().is_err());
    }

    #[test]
    fn refuses_a_blank_a_control_or_any_other_punctuation() {
        for name in ["alex martin", "alex\u{0}", "alex@corp", "alex/ops"] {
            assert!(name.parse::<PrincipalName>().is_err(), "{name:?}");
        }
    }

    #[test]
    fn a_name_starts_with_a_letter_or_a_digit() {
        assert!("2alex".parse::<PrincipalName>().is_ok());
        for name in [".alex", "-alex", "_alex"] {
            assert!(name.parse::<PrincipalName>().is_err(), "{name:?}");
        }
    }

    #[test]
    fn refuses_a_name_longer_than_sixty_four_characters() {
        assert!("a".repeat(64).parse::<PrincipalName>().is_ok());
        assert!("a".repeat(65).parse::<PrincipalName>().is_err());
    }
}
