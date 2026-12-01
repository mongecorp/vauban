use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

/// What the session cookie carries: 256 random bits, known only to the browser holding it.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionSecret([u8; 32]);

/// What the session row keeps of its secret, so a read of the table yields no live session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionHash(pub [u8; 32]);

impl SessionSecret {
    pub fn generate() -> Self {
        let mut bytes = [0; 32];
        getrandom::fill(&mut bytes).expect("the operating system provides randomness");
        Self(bytes)
    }

    /// Reads a secret back from its cookie value; anything else is no secret at all.
    pub fn from_cookie(value: &str) -> Option<Self> {
        let bytes = URL_SAFE_NO_PAD.decode(value).ok()?;
        Some(Self(bytes.try_into().ok()?))
    }

    pub fn to_cookie(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }

    pub fn hash(&self) -> SessionHash {
        SessionHash(Sha256::digest(self.0).into())
    }
}

impl fmt::Debug for SessionSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SessionSecret(…)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_secrets_are_never_the_same() {
        assert_ne!(SessionSecret::generate(), SessionSecret::generate());
    }

    #[test]
    fn a_secret_reads_back_from_its_cookie_value() {
        let secret = SessionSecret::generate();
        assert_eq!(
            SessionSecret::from_cookie(&secret.to_cookie()),
            Some(secret)
        );
    }

    #[test]
    fn a_cookie_value_of_the_wrong_shape_is_no_secret() {
        assert_eq!(SessionSecret::from_cookie("not-a-secret"), None);
        assert_eq!(SessionSecret::from_cookie("%%%"), None);
    }

    #[test]
    fn the_hash_is_not_the_secret() {
        let secret = SessionSecret::generate();
        assert_ne!(secret.hash().0, secret.0);
    }

    #[test]
    fn a_secret_never_shows_in_debug_output() {
        let secret = SessionSecret::generate();
        assert!(!format!("{secret:?}").contains(&secret.to_cookie()));
    }
}
