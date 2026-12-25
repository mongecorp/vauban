use core::net::IpAddr;
use std::time::Duration;

use vauban_identity_contract::PrincipalId;

use super::{
    HeldFactorKinds, IdentityStoreError, Passkeys, Passwords, PasswordsBusy, PendingSessions,
    Principals, SecondFactorPolicy, Sessions, SignInThrottle, SignedInPrincipal, TotpFactors,
    held_factor_kinds,
};
use crate::domain::{
    ADDRESS_POLICY, LONGEST_PASSWORD, NAME_POLICY, Password, PrincipalName, SessionSecret,
    ThrottleKey,
};

/// A sign-in as it arrived: the name exactly as typed, and the client it came from.
pub struct SignInAttempt<'a> {
    pub name: &'a str,
    pub password: &'a Password,
    pub address: IpAddr,
}

#[derive(Debug)]
pub struct SignedIn {
    pub secret: SessionSecret,
    pub principal: SignedInPrincipal,
}

/// Where a right password leads: a session, one pending one of the second factors held, or one
/// pending the enrolment of a factor the install requires.
#[derive(Debug)]
pub enum SignInStep {
    SignedIn(SignedIn),
    SecondFactorDue(SessionSecret, HeldFactorKinds),
    SecondFactorEnrolmentDue(SessionSecret),
}

/// Where a sign-in finds whether a second factor is due, and keeps the session pending it.
pub struct SecondFactors<'a, Q, F, K, X> {
    pub pending: &'a Q,
    pub totp: &'a F,
    pub passkeys: &'a K,
    pub policy: &'a X,
}

#[derive(Debug, thiserror::Error)]
pub enum SignInError {
    /// The same refusal for an unknown or malformed name and a wrong password.
    #[error("the name or the password is not right")]
    Refused,
    /// Too many attempts on the name or from the address; nothing was checked.
    #[error("too many attempts; try again in {} seconds", .0.as_secs())]
    Throttled(Duration),
    #[error("every password check is in use")]
    Busy,
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
}

impl From<PasswordsBusy> for SignInError {
    fn from(_: PasswordsBusy) -> Self {
        Self::Busy
    }
}

/// Signs in with a password; a principal holding a second factor is left pending it, and one
/// holding none pending its enrolment while the install requires one.
pub async fn sign_in(
    principals: &impl Principals,
    sessions: &impl Sessions,
    passwords: &impl Passwords,
    throttle: &impl SignInThrottle,
    second_factors: SecondFactors<
        '_,
        impl PendingSessions,
        impl TotpFactors,
        impl Passkeys,
        impl SecondFactorPolicy,
    >,
    attempt: SignInAttempt<'_>,
) -> Result<SignInStep, SignInError> {
    let name_key = ThrottleKey::for_name(attempt.name);
    let address_key = ThrottleKey::for_address(attempt.address);
    if let Some(wait) = throttle.attempt(&name_key, &NAME_POLICY).await? {
        return Err(SignInError::Throttled(wait));
    }
    if let Some(wait) = throttle.attempt(&address_key, &ADDRESS_POLICY).await? {
        throttle.refund(&name_key).await?;
        return Err(SignInError::Throttled(wait));
    }
    if attempt.password.expose().len() > LONGEST_PASSWORD {
        return Err(SignInError::Refused);
    }
    let verified = verify(principals, passwords, &attempt).await;
    if matches!(verified, Err(SignInError::Busy)) {
        throttle.refund(&name_key).await?;
        throttle.refund(&address_key).await?;
    }
    let Some((principal, name)) = verified? else {
        return Err(SignInError::Refused);
    };
    throttle.forgive(&name_key).await?;
    throttle.refund(&address_key).await?;
    let secret = SessionSecret::generate();
    let held = held_factor_kinds(second_factors.totp, second_factors.passkeys, principal).await?;
    if held.holds_any() {
        second_factors
            .pending
            .open(&secret.hash(), principal)
            .await?;
        return Ok(SignInStep::SecondFactorDue(secret, held));
    }
    if second_factors.policy.is_required().await? {
        second_factors
            .pending
            .open(&secret.hash(), principal)
            .await?;
        return Ok(SignInStep::SecondFactorEnrolmentDue(secret));
    }
    sessions.open(&secret.hash(), principal).await?;
    Ok(SignInStep::SignedIn(SignedIn {
        secret,
        principal: SignedInPrincipal {
            id: principal,
            name,
        },
    }))
}

/// Forgets the attempts no policy counts any more.
pub async fn forget_quiet_attempts(
    throttle: &impl SignInThrottle,
) -> Result<u64, IdentityStoreError> {
    let quiet_period = NAME_POLICY.quiet_period.max(ADDRESS_POLICY.quiet_period);
    throttle.forget_quiet(quiet_period).await
}

/// The principal the password proves, if it proves one. A malformed or unknown name is checked
/// against the decoy, so every refusal costs the same.
async fn verify(
    principals: &impl Principals,
    passwords: &impl Passwords,
    attempt: &SignInAttempt<'_>,
) -> Result<Option<(PrincipalId, PrincipalName)>, SignInError> {
    let name = attempt.name.parse::<PrincipalName>().ok();
    let credential = match &name {
        Some(name) => principals.credential(name).await?,
        None => None,
    };
    let stored = credential.as_ref().map(|held| &held.password);
    let is_verified = passwords.verify(attempt.password, stored).await?;
    let proven = credential
        .zip(name)
        .filter(|_| is_verified)
        .map(|(held, name)| (held.principal, name));
    Ok(proven)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::*;
    use crate::application::{
        HeldCredential, HeldSession, ListedServiceAccount, NoSecondFactors, SecondStepProof,
    };
    use crate::domain::{PasswordHash, SessionHash, SessionLifetime, ThrottlePolicy};

    const RIGHT: &str = "correct horse battery staple";

    #[derive(Default)]
    struct OnePrincipal;

    impl Principals for OnePrincipal {
        async fn credential(
            &self,
            name: &PrincipalName,
        ) -> Result<Option<HeldCredential>, IdentityStoreError> {
            Ok((name.to_string() == "alex").then(|| HeldCredential {
                principal: PrincipalId::from_uuid(uuid::Uuid::nil()),
                password: PasswordHash::new(RIGHT.to_owned()),
            }))
        }

        async fn create(
            &self,
            _: &PrincipalName,
            _: &PasswordHash,
        ) -> Result<bool, IdentityStoreError> {
            Ok(false)
        }

        async fn create_service(
            &self,
            _: &PrincipalName,
        ) -> Result<Option<crate::application::Arrival>, IdentityStoreError> {
            Ok(None)
        }

        async fn service_named(
            &self,
            _: &PrincipalName,
        ) -> Result<Option<PrincipalId>, IdentityStoreError> {
            Ok(None)
        }

        async fn service_in_use(
            &self,
            _: &PrincipalName,
        ) -> Result<Option<PrincipalId>, IdentityStoreError> {
            Ok(None)
        }

        async fn named(
            &self,
            _: &PrincipalName,
        ) -> Result<Option<PrincipalId>, IdentityStoreError> {
            Ok(None)
        }

        async fn services(&self) -> Result<Vec<ListedServiceAccount>, IdentityStoreError> {
            Ok(Vec::new())
        }
    }

    #[derive(Default)]
    struct OpenedSessions;

    impl Sessions for OpenedSessions {
        async fn open(&self, _: &SessionHash, _: PrincipalId) -> Result<(), IdentityStoreError> {
            Ok(())
        }
        async fn open_after_second_step(
            &self,
            _: &SessionHash,
            _: PrincipalId,
            _: SecondStepProof,
        ) -> Result<(), IdentityStoreError> {
            Ok(())
        }
        async fn find(&self, _: &SessionHash) -> Result<Option<HeldSession>, IdentityStoreError> {
            Ok(None)
        }
        async fn mark_proven(&self, _: &SessionHash) -> Result<(), IdentityStoreError> {
            Ok(())
        }
        async fn extend(&self, _: &SessionHash) -> Result<(), IdentityStoreError> {
            Ok(())
        }
        async fn close(&self, _: &SessionHash) -> Result<(), IdentityStoreError> {
            Ok(())
        }
        async fn close_ended(&self, _: SessionLifetime) -> Result<u64, IdentityStoreError> {
            Ok(0)
        }
    }

    /// Compares as text, and records what it was asked to check against.
    #[derive(Default)]
    struct RecordedPasswords {
        is_busy: bool,
        checked: Mutex<Vec<Option<String>>>,
    }

    impl Passwords for RecordedPasswords {
        async fn hash(&self, password: &Password) -> Result<PasswordHash, PasswordsBusy> {
            Ok(PasswordHash::new(password.expose().to_owned()))
        }

        async fn verify(
            &self,
            password: &Password,
            stored: Option<&PasswordHash>,
        ) -> Result<bool, PasswordsBusy> {
            if self.is_busy {
                return Err(PasswordsBusy);
            }
            self.checked
                .lock()
                .unwrap()
                .push(stored.map(|hash| hash.as_str().to_owned()));
            Ok(stored.is_some_and(|hash| hash.as_str() == password.expose()))
        }
    }

    /// Counts attempts per key with the real policy, and waits as long as it says.
    #[derive(Default)]
    struct CountedThrottle(Mutex<HashMap<[u8; 32], u32>>);

    impl CountedThrottle {
        fn count(&self, key: &ThrottleKey) -> u32 {
            *self.0.lock().unwrap().get(&key.0).unwrap_or(&0)
        }
    }

    impl SignInThrottle for CountedThrottle {
        async fn attempt(
            &self,
            key: &ThrottleKey,
            policy: &ThrottlePolicy,
        ) -> Result<Option<Duration>, IdentityStoreError> {
            let mut counts = self.0.lock().unwrap();
            let count = counts.entry(key.0).or_default();
            if let Some(wait) = policy.delay_after(*count) {
                return Ok(Some(wait));
            }
            *count += 1;
            Ok(policy.delay_after(*count))
        }

        async fn refund(&self, key: &ThrottleKey) -> Result<(), IdentityStoreError> {
            if let Some(count) = self.0.lock().unwrap().get_mut(&key.0) {
                *count = count.saturating_sub(1);
            }
            Ok(())
        }

        async fn forgive(&self, key: &ThrottleKey) -> Result<(), IdentityStoreError> {
            self.0.lock().unwrap().remove(&key.0);
            Ok(())
        }

        async fn forget_quiet(&self, _: Duration) -> Result<u64, IdentityStoreError> {
            Ok(0)
        }
    }

    #[derive(Default)]
    struct Install {
        passwords: RecordedPasswords,
        throttle: CountedThrottle,
    }

    const HOME: &str = "10.0.0.1";

    impl Install {
        async fn sign_in_from(
            &self,
            address: &str,
            name: &str,
            password: &str,
        ) -> Result<SignInStep, SignInError> {
            let password = Password::new(password.to_owned());
            sign_in(
                &OnePrincipal,
                &OpenedSessions,
                &self.passwords,
                &self.throttle,
                SecondFactors {
                    pending: &NoSecondFactors,
                    totp: &NoSecondFactors,
                    passkeys: &NoSecondFactors,
                    policy: &NoSecondFactors,
                },
                SignInAttempt {
                    name,
                    password: &password,
                    address: address.parse().unwrap(),
                },
            )
            .await
        }

        async fn sign_in(&self, name: &str, password: &str) -> Result<SignInStep, SignInError> {
            self.sign_in_from(HOME, name, password).await
        }

        async fn fail(&self, name: &str, times: u32) {
            for _ in 0..times {
                let _ = self.sign_in(name, "wrong").await;
            }
        }

        fn checks(&self) -> Vec<Option<String>> {
            self.passwords.checked.lock().unwrap().clone()
        }
    }

    #[tokio::test]
    async fn signs_in_with_the_right_password() {
        let install = Install::default();
        let signed_in = install.sign_in("alex", RIGHT).await.unwrap();
        assert!(
            matches!(signed_in, SignInStep::SignedIn(session) if session.principal.name.to_string() == "alex")
        );
    }

    #[tokio::test]
    async fn refuses_a_wrong_password() {
        let install = Install::default();
        assert!(matches!(
            install.sign_in("alex", "wrong").await,
            Err(SignInError::Refused)
        ));
    }

    #[tokio::test]
    async fn an_unknown_name_is_checked_against_the_decoy() {
        let install = Install::default();
        let refused = install.sign_in("robin", RIGHT).await;
        assert!(matches!(refused, Err(SignInError::Refused)));
        assert_eq!(install.checks(), [None]);
    }

    #[tokio::test]
    async fn a_malformed_name_is_checked_against_the_decoy_like_an_unknown_one() {
        let install = Install::default();
        let refused = install.sign_in("Alex Martin", RIGHT).await;
        assert!(matches!(refused, Err(SignInError::Refused)));
        assert_eq!(install.checks(), [None]);
    }

    #[tokio::test]
    async fn an_overlong_password_is_refused_without_being_checked() {
        let install = Install::default();
        let overlong = "a".repeat(LONGEST_PASSWORD + 1);
        let refused = install.sign_in("alex", &overlong).await;
        assert!(matches!(refused, Err(SignInError::Refused)));
        assert!(install.checks().is_empty());
    }

    #[tokio::test]
    async fn after_five_attempts_a_name_waits_even_for_the_right_password() {
        let install = Install::default();
        install.fail("alex", 5).await;
        let waiting = install.sign_in("alex", RIGHT).await;
        assert!(
            matches!(waiting, Err(SignInError::Throttled(wait)) if wait == Duration::from_secs(30))
        );
    }

    #[tokio::test]
    async fn a_waiting_name_is_never_checked() {
        let install = Install::default();
        install.fail("alex", 6).await;
        let checked = install.checks().len();
        let _ = install.sign_in("alex", RIGHT).await;
        assert_eq!(install.checks().len(), checked);
    }

    #[tokio::test]
    async fn an_unknown_name_waits_exactly_as_a_known_one_does() {
        let install = Install::default();
        install.fail("robin", 5).await;
        assert!(matches!(
            install.sign_in("robin", RIGHT).await,
            Err(SignInError::Throttled(_))
        ));
    }

    #[tokio::test]
    async fn a_name_waits_whatever_address_tries_it() {
        let install = Install::default();
        install.fail("alex", 5).await;
        assert!(matches!(
            install.sign_in_from("10.9.9.9", "alex", RIGHT).await,
            Err(SignInError::Throttled(_))
        ));
    }

    #[tokio::test]
    async fn signing_in_forgives_the_name_its_earlier_mistakes() {
        let install = Install::default();
        install.fail("alex", 4).await;
        install.sign_in("alex", RIGHT).await.unwrap();
        install.fail("alex", 4).await;
        assert!(install.sign_in("alex", RIGHT).await.is_ok());
    }

    #[tokio::test]
    async fn an_address_trying_fifty_names_waits_before_the_fifty_first() {
        let install = Install::default();
        for attempt in 0..50 {
            let _ = install.sign_in(&format!("spray{attempt}"), "wrong").await;
        }
        assert!(matches!(
            install.sign_in("alex", RIGHT).await,
            Err(SignInError::Throttled(_))
        ));
        assert!(
            install
                .sign_in_from("10.0.0.2", "alex", RIGHT)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn an_attempt_refused_for_its_address_does_not_count_against_the_name() {
        let install = Install::default();
        for attempt in 0..50 {
            let _ = install.sign_in(&format!("spray{attempt}"), "wrong").await;
        }
        let _ = install.sign_in("alex", RIGHT).await;
        assert_eq!(install.throttle.count(&ThrottleKey::for_name("alex")), 0);
    }

    #[tokio::test]
    async fn an_attempt_the_checks_were_too_busy_for_counts_against_nothing() {
        let install = Install {
            passwords: RecordedPasswords {
                is_busy: true,
                ..RecordedPasswords::default()
            },
            ..Install::default()
        };
        let busy = install.sign_in("alex", RIGHT).await;
        assert!(matches!(busy, Err(SignInError::Busy)));
        assert_eq!(install.throttle.count(&ThrottleKey::for_name("alex")), 0);
        let home = ThrottleKey::for_address(HOME.parse().unwrap());
        assert_eq!(install.throttle.count(&home), 0);
    }
}
