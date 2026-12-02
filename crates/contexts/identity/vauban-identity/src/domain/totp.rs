use std::fmt;
use std::time::SystemTime;

use totp_rs::{Algorithm, Builder, Totp};

use super::PrincipalName;

/// A time-based one-time code factor's shared secret: 160 random bits (RFC 4226, RFC 6238).
#[derive(Clone, PartialEq, Eq)]
pub struct TotpSecret(Vec<u8>);

/// A thirty-second window of time, counted from the Unix epoch, a code belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TimeStep(pub u64);

const SECRET_BYTES: usize = 20;
const DIGITS: u8 = 6;
const STEP_SECONDS: u64 = 30;
const ISSUER: &str = "Vauban";

impl TimeStep {
    pub fn at(now: SystemTime) -> Self {
        let seconds = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        Self(seconds / STEP_SECONDS)
    }
}

impl TotpSecret {
    pub fn generate() -> Self {
        let mut bytes = vec![0; SECRET_BYTES];
        getrandom::fill(&mut bytes).expect("the operating system provides randomness");
        Self(bytes)
    }

    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// The secret as an authenticator app is given it by hand: base32, unpadded.
    pub fn to_base32(&self) -> String {
        self.window().secret().to_base32()
    }

    /// The `otpauth://` URI an authenticator app reads from a QR code.
    pub fn to_uri(&self, principal: &PrincipalName) -> String {
        Builder::new()
            .with_algorithm(Algorithm::SHA1)
            .with_digits(DIGITS)
            .with_step_duration(STEP_SECONDS)
            .with_secret(self.0.clone())
            .with_issuer(Some(ISSUER))
            .with_account_name(principal.to_string())
            .build_noncompliant()
            .to_url()
            .expect("a principal name holds no colon and is never empty")
    }

    /// The code for `step`.
    pub fn code_at(&self, step: TimeStep) -> String {
        self.window().generate(step.0 * STEP_SECONDS).to_string()
    }

    /// The step `code` belongs to, if it is the code of the step at `now`, the one before or the
    /// one after, and that step is later than `last_used`: each code is accepted once.
    pub fn matching_step(
        &self,
        code: &str,
        now: SystemTime,
        last_used: Option<TimeStep>,
    ) -> Option<TimeStep> {
        if code.len() != usize::from(DIGITS) || !code.bytes().all(|digit| digit.is_ascii_digit()) {
            return None;
        }
        let current = TimeStep::at(now).0;
        let exact = self.window();
        [current.saturating_sub(1), current, current + 1]
            .into_iter()
            .map(TimeStep)
            .filter(|step| last_used.is_none_or(|used| *step > used))
            .find(|step| exact.check(code, step.0 * STEP_SECONDS).is_some())
    }

    fn window(&self) -> Totp {
        Builder::new()
            .with_algorithm(Algorithm::SHA1)
            .with_digits(DIGITS)
            .with_skew(0)
            .with_step_duration(STEP_SECONDS)
            .with_secret(self.0.clone())
            .build_noncompliant()
    }
}

impl fmt::Debug for TotpSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TotpSecret(…)")
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// RFC 6238, appendix B: the SHA-1 seed, and its eight-digit codes cut to six.
    const RFC_SEED: &[u8] = b"12345678901234567890";

    fn rfc_secret() -> TotpSecret {
        TotpSecret::from_bytes(RFC_SEED.to_vec())
    }

    fn at(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
    }

    #[test]
    fn the_code_of_a_step_is_the_one_rfc_6238_gives() {
        assert_eq!(rfc_secret().code_at(TimeStep::at(at(59))), "287082");
        assert_eq!(
            rfc_secret().code_at(TimeStep::at(at(1_111_111_109))),
            "081804"
        );
    }

    #[test]
    fn accepts_the_code_of_the_current_step() {
        let step = rfc_secret().matching_step("287082", at(59), None);
        assert_eq!(step, Some(TimeStep(1)));
    }

    #[test]
    fn accepts_the_code_of_the_step_before_and_of_the_step_after() {
        let code = rfc_secret().code_at(TimeStep(10));
        assert_eq!(
            rfc_secret().matching_step(&code, at(11 * 30), None),
            Some(TimeStep(10))
        );
        assert_eq!(
            rfc_secret().matching_step(&code, at(9 * 30), None),
            Some(TimeStep(10))
        );
    }

    #[test]
    fn refuses_the_code_of_a_step_two_away() {
        let code = rfc_secret().code_at(TimeStep(10));
        assert_eq!(rfc_secret().matching_step(&code, at(12 * 30), None), None);
        assert_eq!(rfc_secret().matching_step(&code, at(8 * 30), None), None);
    }

    #[test]
    fn refuses_a_code_of_a_step_already_used() {
        let code = rfc_secret().code_at(TimeStep(10));
        let replayed = rfc_secret().matching_step(&code, at(10 * 30), Some(TimeStep(10)));
        assert_eq!(replayed, None);
    }

    #[test]
    fn refuses_a_code_of_a_step_before_the_one_last_used() {
        let code = rfc_secret().code_at(TimeStep(9));
        let earlier = rfc_secret().matching_step(&code, at(10 * 30), Some(TimeStep(10)));
        assert_eq!(earlier, None);
    }

    #[test]
    fn refuses_anything_but_six_digits() {
        let code = rfc_secret().code_at(TimeStep(10));
        let padded = format!(" {code}");
        assert_eq!(rfc_secret().matching_step(&padded, at(10 * 30), None), None);
    }

    #[test]
    fn two_secrets_are_never_the_same() {
        assert_ne!(TotpSecret::generate(), TotpSecret::generate());
    }

    #[test]
    fn the_uri_names_the_issuer_and_the_principal() {
        let uri = rfc_secret().to_uri(&"alex".parse().unwrap());
        assert!(uri.starts_with("otpauth://totp/Vauban:alex?secret="));
        assert!(uri.contains("issuer=Vauban"));
    }
}
