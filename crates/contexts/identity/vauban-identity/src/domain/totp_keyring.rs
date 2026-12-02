use std::fmt;
use std::str::FromStr;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

use super::TotpSecret;

/// The keys TOTP secrets are kept encrypted under, by id: the first listed encrypts, every
/// listed one decrypts, so a key is rotated by listing a new one first.
#[derive(Clone)]
pub struct TotpKeyring(Vec<(String, Aes256Gcm)>);

/// A TOTP secret as kept: AES-256-GCM under the key it names, bound to the factor it belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedTotpSecret {
    pub key_id: String,
    /// The nonce, then the ciphertext and its tag.
    pub sealed: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidTotpKeyring {
    #[error("TOTP keys are `id=key` pairs, comma-separated")]
    Shape,
    #[error("TOTP key `{0}` is not base64 of exactly {KEY_BYTES} bytes")]
    Key(String),
}

/// The keyring holds no key, so no TOTP secret can be kept.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("no TOTP key is configured")]
pub struct NoTotpKey;

const KEY_BYTES: usize = 32;
const NONCE_BYTES: usize = 12;

impl FromStr for TotpKeyring {
    type Err = InvalidTotpKeyring;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        text.split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(|entry| {
                let (id, encoded) = entry.split_once('=').ok_or(InvalidTotpKeyring::Shape)?;
                let key = URL_SAFE_NO_PAD
                    .decode(encoded.trim_end_matches('='))
                    .or_else(|_| STANDARD.decode(encoded))
                    .ok()
                    .and_then(|key| Aes256Gcm::new_from_slice(&key).ok())
                    .ok_or_else(|| InvalidTotpKeyring::Key(id.to_owned()))?;
                Ok((id.to_owned(), key))
            })
            .collect::<Result<_, _>>()
            .map(Self)
    }
}

impl fmt::Debug for TotpKeyring {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ids: Vec<_> = self.0.iter().map(|(id, _)| id.as_str()).collect();
        write!(formatter, "TotpKeyring({ids:?})")
    }
}

impl TotpKeyring {
    /// A keyring holding no key: nothing can be enrolled, and nothing kept opens.
    pub fn empty() -> Self {
        Self(Vec::new())
    }

    /// The id of the key that encrypts.
    pub fn newest(&self) -> Option<&str> {
        self.0.first().map(|(id, _)| id.as_str())
    }

    /// Encrypts `secret` under the newest key, bound to `factor`.
    pub fn seal(
        &self,
        factor: uuid::Uuid,
        secret: &TotpSecret,
    ) -> Result<SealedTotpSecret, NoTotpKey> {
        let (id, key) = self.0.first().ok_or(NoTotpKey)?;
        let mut nonce = [0; NONCE_BYTES];
        getrandom::fill(&mut nonce).expect("the operating system provides randomness");
        let payload = Payload {
            msg: secret.expose(),
            aad: factor.as_bytes(),
        };
        let ciphertext = key
            .encrypt(&Nonce::from(nonce), payload)
            .expect("AES-GCM encrypts a short secret");
        Ok(SealedTotpSecret {
            key_id: id.clone(),
            sealed: [nonce.as_slice(), &ciphertext].concat(),
        })
    }

    /// The secret `sealed` holds for `factor`; none when its key is not on the ring, or it was
    /// sealed for another factor or altered.
    pub fn open(&self, factor: uuid::Uuid, sealed: &SealedTotpSecret) -> Option<TotpSecret> {
        let (_, key) = self.0.iter().find(|(id, _)| *id == sealed.key_id)?;
        let (nonce, ciphertext) = sealed.sealed.split_at_checked(NONCE_BYTES)?;
        let nonce: [u8; NONCE_BYTES] = nonce.try_into().ok()?;
        let payload = Payload {
            msg: ciphertext,
            aad: factor.as_bytes(),
        };
        let secret = key.decrypt(&Nonce::from(nonce), payload).ok()?;
        Some(TotpSecret::from_bytes(secret))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD: &str = "old=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
    const NEW: &str = "new=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI";

    fn keyring(text: &str) -> TotpKeyring {
        text.parse().unwrap()
    }

    fn factor() -> uuid::Uuid {
        uuid::Uuid::now_v7()
    }

    #[test]
    fn opens_what_it_sealed() {
        let (ring, factor, secret) = (keyring(NEW), factor(), TotpSecret::generate());
        let sealed = ring.seal(factor, &secret).unwrap();
        assert_eq!(ring.open(factor, &sealed), Some(secret));
    }

    #[test]
    fn the_sealed_secret_does_not_hold_the_secret_in_the_clear() {
        let secret = TotpSecret::generate();
        let sealed = keyring(NEW).seal(factor(), &secret).unwrap();
        let is_in_the_clear = sealed
            .sealed
            .windows(secret.expose().len())
            .any(|window| window == secret.expose());
        assert!(!is_in_the_clear);
    }

    #[test]
    fn seals_under_the_first_key_listed() {
        let ring = keyring(&format!("{NEW},{OLD}"));
        let sealed = ring.seal(factor(), &TotpSecret::generate()).unwrap();
        assert_eq!(sealed.key_id, "new");
    }

    #[test]
    fn a_secret_sealed_under_an_older_key_still_opens() {
        let (factor, secret) = (factor(), TotpSecret::generate());
        let sealed = keyring(OLD).seal(factor, &secret).unwrap();
        let rotated = keyring(&format!("{NEW},{OLD}"));
        assert_eq!(rotated.open(factor, &sealed), Some(secret));
    }

    #[test]
    fn a_secret_whose_key_was_removed_does_not_open() {
        let factor = factor();
        let sealed = keyring(OLD).seal(factor, &TotpSecret::generate()).unwrap();
        assert_eq!(keyring(NEW).open(factor, &sealed), None);
    }

    #[test]
    fn a_secret_moved_to_another_factor_does_not_open() {
        let ring = keyring(NEW);
        let sealed = ring.seal(factor(), &TotpSecret::generate()).unwrap();
        assert_eq!(ring.open(factor(), &sealed), None);
    }

    #[test]
    fn an_empty_keyring_seals_nothing() {
        let sealed = TotpKeyring::empty().seal(factor(), &TotpSecret::generate());
        assert_eq!(sealed, Err(NoTotpKey));
    }

    #[test]
    fn refuses_a_key_of_other_than_thirty_two_bytes() {
        let short = "short=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(
            short.parse::<TotpKeyring>().unwrap_err(),
            InvalidTotpKeyring::Key("short".to_owned())
        );
    }

    #[test]
    fn its_debug_form_names_the_keys_and_never_shows_them() {
        let shown = format!("{:?}", keyring(&format!("{NEW},{OLD}")));
        assert_eq!(shown, r#"TotpKeyring(["new", "old"])"#);
    }
}
