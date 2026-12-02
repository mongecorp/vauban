use std::fmt;

use sha2::{Digest, Sha256};

/// How many recovery codes a principal is issued at once (SAD §4.6.7).
pub const RECOVERY_CODES_ISSUED: usize = 10;

/// Letters and digits a reader cannot mistake for one another.
const ALPHABET: &[u8; 32] = b"abcdefghijkmnpqrstuvwxyz23456789";
const LENGTH: usize = 16;
const GROUP: usize = 4;

/// A single-use code that stands in for a second factor: 80 random bits, shown once.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryCode([u8; LENGTH]);

/// What is kept of a recovery code, so a read of the table yields no code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryCodeHash(pub [u8; 32]);

impl RecoveryCode {
    pub fn generate() -> Self {
        let mut bytes = [0; LENGTH];
        getrandom::fill(&mut bytes).expect("the operating system provides randomness");
        Self(bytes.map(|byte| ALPHABET[usize::from(byte) % ALPHABET.len()]))
    }

    /// A fresh set of recovery codes, none the same as another.
    pub fn issue() -> Vec<Self> {
        (0..RECOVERY_CODES_ISSUED)
            .map(|_| Self::generate())
            .collect()
    }

    /// Reads a code as typed, whatever its case, dashes or spaces; anything else is no code.
    pub fn from_typed(typed: &str) -> Option<Self> {
        let symbols: Vec<u8> = typed
            .bytes()
            .filter(|byte| *byte != b'-' && !byte.is_ascii_whitespace())
            .map(|byte| byte.to_ascii_lowercase())
            .collect();
        if !symbols.iter().all(|symbol| ALPHABET.contains(symbol)) {
            return None;
        }
        Some(Self(symbols.try_into().ok()?))
    }

    /// The code in groups of four, as it is shown to be written down.
    pub fn to_shown(&self) -> String {
        self.0
            .chunks(GROUP)
            .map(|group| String::from_utf8_lossy(group).into_owned())
            .collect::<Vec<_>>()
            .join("-")
    }

    pub fn hash(&self) -> RecoveryCodeHash {
        RecoveryCodeHash(Sha256::digest(self.0).into())
    }
}

impl fmt::Debug for RecoveryCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RecoveryCode(…)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ten_codes_are_issued_and_no_two_are_the_same() {
        let codes = RecoveryCode::issue();
        let distinct: std::collections::HashSet<_> =
            codes.iter().map(RecoveryCode::to_shown).collect();
        assert_eq!((codes.len(), distinct.len()), (10, 10));
    }

    #[test]
    fn a_code_is_shown_in_four_groups_of_four() {
        let shown = RecoveryCode::generate().to_shown();
        let groups: Vec<_> = shown.split('-').map(str::len).collect();
        assert_eq!(groups, [4, 4, 4, 4]);
    }

    #[test]
    fn a_code_reads_back_from_how_it_is_shown() {
        let code = RecoveryCode::generate();
        assert_eq!(RecoveryCode::from_typed(&code.to_shown()), Some(code));
    }

    #[test]
    fn a_code_typed_in_capitals_without_dashes_is_the_same_code() {
        let code = RecoveryCode::generate();
        let typed = code.to_shown().replace('-', " ").to_uppercase();
        assert_eq!(RecoveryCode::from_typed(&typed), Some(code));
    }

    #[test]
    fn a_letter_outside_the_alphabet_is_no_code() {
        assert_eq!(RecoveryCode::from_typed("abcd-efgh-ijkl-mnpq"), None);
    }

    #[test]
    fn a_code_one_letter_short_is_no_code() {
        assert_eq!(RecoveryCode::from_typed("abcd-efgh-ijkm-npq"), None);
    }

    #[test]
    fn the_same_code_always_has_the_same_hash() {
        let code = RecoveryCode::generate();
        let typed = RecoveryCode::from_typed(&code.to_shown()).unwrap();
        assert_eq!(code.hash(), typed.hash());
    }

    #[test]
    fn two_codes_have_different_hashes() {
        assert_ne!(
            RecoveryCode::generate().hash(),
            RecoveryCode::generate().hash()
        );
    }
}
