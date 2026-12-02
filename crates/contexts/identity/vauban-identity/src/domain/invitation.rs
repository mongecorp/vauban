use std::fmt;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

/// How long an invitation may be accepted (VADR-025).
pub const INVITATION_LIFETIME: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// What an invitation is: 256 random bits, shown once to the administrator who issued it.
#[derive(Clone, PartialEq, Eq)]
pub struct InvitationSecret([u8; 32]);

/// What the invitation row keeps of its secret, so a read of the table accepts nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvitationHash(pub [u8; 32]);

impl InvitationSecret {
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

    pub fn hash(&self) -> InvitationHash {
        InvitationHash(Sha256::digest(self.0).into())
    }
}

impl fmt::Debug for InvitationSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("InvitationSecret(…)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_reads_back_from_its_text() {
        let secret = InvitationSecret::generate();
        assert_eq!(InvitationSecret::from_text(&secret.to_text()), Some(secret));
    }

    #[test]
    fn a_secret_never_shows_in_debug_output() {
        let secret = InvitationSecret::generate();
        assert!(!format!("{secret:?}").contains(&secret.to_text()));
    }

    #[test]
    fn an_invitation_lasts_seven_days() {
        assert_eq!(INVITATION_LIFETIME.as_secs(), 7 * 24 * 60 * 60);
    }
}
