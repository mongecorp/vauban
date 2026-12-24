use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

/// What a token is: 256 random bits, shown once to whoever minted it.
#[derive(Clone, PartialEq, Eq)]
pub struct TokenSecret([u8; 32]);

/// What the token row keeps of its secret, so a read of the table yields no usable token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenHash(pub [u8; 32]);

impl TokenSecret {
    pub fn generate() -> Self {
        let mut bytes = [0; 32];
        getrandom::fill(&mut bytes).expect("the operating system provides randomness");
        Self(bytes)
    }

    /// Reads a secret back as a client presents it; anything else is no secret at all.
    pub fn from_text(value: &str) -> Option<Self> {
        let bytes = URL_SAFE_NO_PAD.decode(value).ok()?;
        Some(Self(bytes.try_into().ok()?))
    }

    pub fn to_text(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }

    pub fn hash(&self) -> TokenHash {
        TokenHash(Sha256::digest(self.0).into())
    }
}

impl fmt::Debug for TokenSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TokenSecret(…)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_secrets_are_never_the_same() {
        assert_ne!(TokenSecret::generate(), TokenSecret::generate());
    }

    #[test]
    fn a_minted_secret_has_the_shape_a_pipeline_is_told_to_exchange() {
        assert!(vauban_identity_contract::is_token_secret(
            &TokenSecret::generate().to_text()
        ));
    }

    #[test]
    fn a_secret_reads_back_from_its_text() {
        let secret = TokenSecret::generate();
        assert_eq!(TokenSecret::from_text(&secret.to_text()), Some(secret));
    }

    #[test]
    fn text_of_the_wrong_shape_is_no_secret() {
        assert_eq!(TokenSecret::from_text("not-a-secret"), None);
        assert_eq!(TokenSecret::from_text("%%%"), None);
    }

    #[test]
    fn the_hash_is_not_the_secret() {
        let secret = TokenSecret::generate();
        assert_ne!(secret.hash().0, secret.0);
    }

    #[test]
    fn a_secret_never_shows_in_debug_output() {
        let secret = TokenSecret::generate();
        assert!(!format!("{secret:?}").contains(&secret.to_text()));
    }
}
