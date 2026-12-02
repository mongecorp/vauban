use super::{BreachedPasswords, Passwords, PasswordsBusy};
use crate::domain::{ChosenPassword, Password, PasswordHash, WeakPassword};

/// What a password a person chooses passes through before it is kept: the policy, the breach
/// corpus if one is asked, and the bounded hasher (VADR-030).
pub struct PasswordChoice<'a, H, B> {
    pub passwords: &'a H,
    pub breaches: &'a B,
}

#[derive(Debug, thiserror::Error)]
pub enum ChoiceError {
    #[error(transparent)]
    Weak(#[from] WeakPassword),
    #[error(transparent)]
    Busy(#[from] PasswordsBusy),
}

impl<H: Passwords, B: BreachedPasswords> PasswordChoice<'_, H, B> {
    /// The hash to keep, if `password` holds against the person's `own_words` and the corpus.
    pub async fn accept(
        &self,
        password: Password,
        own_words: &[&str],
    ) -> Result<PasswordHash, ChoiceError> {
        let chosen = ChosenPassword::new(password, own_words)?;
        let is_breached = self.breaches.is_breached(chosen.password()).await;
        let chosen = chosen.unless_breached(is_breached)?;
        Ok(self.passwords.hash(&chosen.into_password()).await?)
    }
}
