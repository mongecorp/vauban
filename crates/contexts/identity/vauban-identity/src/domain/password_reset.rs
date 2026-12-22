use std::fmt;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

/// How long a reset link may be used.
pub const RESET_LINK_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

/// What a reset link is: 256 random bits, shown once to the administrator who issued it.
#[derive(Clone, PartialEq, Eq)]
pub struct ResetSecret([u8; 32]);

/// What the reset row keeps of its secret, so a read of the table resets nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResetHash(pub [u8; 32]);

impl ResetSecret {
    pub fn generate() -> Self {
        let mut bytes = [0; 32];
        getrandom::fill(&mut bytes).expect("the operating system provides randomness");
        Self(bytes)
    }

    /// Reads a secret back as the person presents it; anything else is no secret at all.
    pub fn from_text(value: &str) -> Option<Self> {
        let bytes = URL_SAFE_NO_PAD.decode(value).ok()?;
        Some(Self(bytes.try_into().ok()?))
    }

    pub fn to_text(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }

    pub fn hash(&self) -> ResetHash {
        ResetHash(Sha256::digest(self.0).into())
    }
}

impl fmt::Debug for ResetSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ResetSecret(…)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_reads_back_from_its_text() {
        let secret = ResetSecret::generate();
        assert_eq!(ResetSecret::from_text(&secret.to_text()), Some(secret));
    }

    #[test]
    fn a_secret_never_shows_in_debug_output() {
        let secret = ResetSecret::generate();
        assert!(!format!("{secret:?}").contains(&secret.to_text()));
    }

    #[test]
    fn a_reset_link_lasts_a_day() {
        assert_eq!(RESET_LINK_LIFETIME.as_secs(), 24 * 60 * 60);
    }
}
