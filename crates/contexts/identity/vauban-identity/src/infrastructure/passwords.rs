use std::sync::LazyLock;

use argon2::password_hash::{PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Argon2, PasswordHash as Phc};

use crate::application::{IdentityStoreError, Passwords};
use crate::domain::{Password, PasswordHash};

/// Argon2id with the crate's defaults, run off the async executor.
#[derive(Clone, Copy)]
pub struct Argon2Passwords;

/// Checked against when no principal holds the name, so a refusal takes as long either way.
static DECOY: LazyLock<String> = LazyLock::new(|| {
    hash_blocking(&Password::new("decoy".to_owned())).expect("hashing a constant succeeds")
});

fn hash_blocking(password: &Password) -> Result<String, argon2::password_hash::Error> {
    let mut salt = [0; 16];
    getrandom::fill(&mut salt).expect("the operating system provides randomness");
    let salt = SaltString::encode_b64(&salt)?;
    Ok(Argon2::default()
        .hash_password(password.expose().as_bytes(), &salt)?
        .to_string())
}

fn verify_blocking(password: &Password, stored: &str) -> bool {
    Phc::new(stored).is_ok_and(|phc| {
        Argon2::default()
            .verify_password(password.expose().as_bytes(), &phc)
            .is_ok()
    })
}

impl Passwords for Argon2Passwords {
    async fn hash(&self, password: &Password) -> Result<PasswordHash, IdentityStoreError> {
        let password = password.clone();
        tokio::task::spawn_blocking(move || hash_blocking(&password))
            .await
            .map_err(|error| IdentityStoreError(error.to_string()))?
            .map(PasswordHash::new)
            .map_err(|error| IdentityStoreError(error.to_string()))
    }

    async fn verify(&self, password: &Password, stored: Option<&PasswordHash>) -> bool {
        let password = password.clone();
        let stored = stored.map(|hash| hash.as_str().to_owned());
        tokio::task::spawn_blocking(move || match stored {
            Some(stored) => verify_blocking(&password, &stored),
            None => {
                verify_blocking(&password, &DECOY);
                false
            }
        })
        .await
        .unwrap_or(false)
    }
}
