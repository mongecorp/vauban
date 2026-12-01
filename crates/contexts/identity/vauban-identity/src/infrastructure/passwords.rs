use std::sync::{Arc, LazyLock};
use std::time::Duration;

use argon2::password_hash::{PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Argon2, PasswordHash as Phc};
use tokio::sync::Semaphore;

use crate::application::{Passwords, PasswordsBusy};
use crate::domain::{Password, PasswordHash};

/// Argon2id with the crate's defaults, off the async executor, a bounded number at a time: each
/// check holds about 19 MiB, so a flood of sign-ins queues rather than exhausting memory.
#[derive(Clone)]
pub struct Argon2Passwords {
    permits: Arc<Semaphore>,
}

/// How long a check waits for its turn before the caller is told to come back.
const LONGEST_WAIT: Duration = Duration::from_secs(2);

/// Checked against when no principal holds the name, so a refusal takes as long either way.
static DECOY: LazyLock<String> = LazyLock::new(|| {
    hash_blocking(&Password::new("decoy".to_owned())).expect("hashing a constant succeeds")
});

impl Argon2Passwords {
    pub fn new(concurrent_checks: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(concurrent_checks.max(1))),
        }
    }

    async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, PasswordsBusy> {
        let permit = tokio::time::timeout(LONGEST_WAIT, self.permits.clone().acquire_owned())
            .await
            .map_err(|_| PasswordsBusy)?
            .map_err(|_| PasswordsBusy)?;
        let result = tokio::task::spawn_blocking(move || {
            let outcome = work();
            drop(permit);
            outcome
        })
        .await
        .map_err(|_| PasswordsBusy)?;
        Ok(result)
    }
}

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
    async fn hash(&self, password: &Password) -> Result<PasswordHash, PasswordsBusy> {
        let password = password.clone();
        let phc = self
            .run(move || hash_blocking(&password))
            .await?
            .expect("Argon2 with its default parameters and a 16-byte salt hashes any input");
        Ok(PasswordHash::new(phc))
    }

    async fn verify(
        &self,
        password: &Password,
        stored: Option<&PasswordHash>,
    ) -> Result<bool, PasswordsBusy> {
        let password = password.clone();
        let stored = stored.map(|hash| hash.as_str().to_owned());
        self.run(move || match stored {
            Some(stored) => verify_blocking(&password, &stored),
            None => {
                verify_blocking(&password, &DECOY);
                false
            }
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_hashed_password_verifies_and_another_does_not() {
        let passwords = Argon2Passwords::new(1);
        let hash = passwords
            .hash(&Password::new("right".to_owned()))
            .await
            .unwrap();
        assert!(
            passwords
                .verify(&Password::new("right".to_owned()), Some(&hash))
                .await
                .unwrap()
        );
        assert!(
            !passwords
                .verify(&Password::new("wrong".to_owned()), Some(&hash))
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn with_nothing_stored_every_password_is_refused() {
        let passwords = Argon2Passwords::new(1);
        assert!(
            !passwords
                .verify(&Password::new("decoy".to_owned()), None)
                .await
                .unwrap()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_check_that_cannot_get_its_turn_is_busy() {
        let passwords = Argon2Passwords::new(1);
        let _held = passwords.permits.clone().acquire_owned().await.unwrap();
        let busy = passwords
            .verify(&Password::new("any".to_owned()), None)
            .await;
        assert!(matches!(busy, Err(PasswordsBusy)));
    }
}
