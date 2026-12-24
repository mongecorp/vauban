//! A public key a repository's trust declares: the one public key block a signature is verified
//! with, what kind it is, and its fingerprint.

use pem::{EncodeConfig, LineEnding, Pem};
use sha2::{Digest as _, Sha256};
use sigstore::crypto::{CosignVerificationKey, Signature};

/// The label of the one block a declared key is.
const PUBLIC_KEY: &str = "PUBLIC KEY";

/// The algorithms Vauban verifies signatures of, by the names declarations, facts and refusals use.
pub const VERIFIED_ALGORITHMS: [&str; 5] =
    ["ecdsa-p256", "ecdsa-p384", "ecdsa-p521", "ed25519", "rsa"];

/// What a declared key is, as the repository's page shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyDescription {
    /// The public key alone, in PEM, as re-encoded from what is verified with it.
    pub key: String,
    /// `ecdsa-p256`, `ecdsa-p384`, `ecdsa-p521`, `ed25519` or `rsa`.
    pub algorithm: &'static str,
    /// `sha256:` and the hex digest of the key's DER SubjectPublicKeyInfo.
    pub fingerprint: String,
}

/// What the key a trust keeps as `text` is, read as a signature is verified with it: its first
/// block; none for one no signature can be verified with.
pub fn described(text: &str) -> Option<KeyDescription> {
    if text.contains('\0') {
        return None;
    }
    of_block(&pem::parse(text).ok()?)
}

/// The key `text` declares: exactly one block, labelled as a public key, of a kind a signature is
/// verified with; none for any other text.
pub fn declared_key(text: &str) -> Option<KeyDescription> {
    if text.contains('\0') {
        return None;
    }
    match pem::parse_many(text).ok()?.as_slice() {
        [block] if block.tag() == PUBLIC_KEY => of_block(block),
        _ => None,
    }
}

fn of_block(block: &Pem) -> Option<KeyDescription> {
    let der = block.contents();
    let algorithm = algorithm_of(&CosignVerificationKey::try_from_der(der).ok()?);
    let digest: String = Sha256::digest(der)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Some(KeyDescription {
        key: pem::encode_config(
            &Pem::new(PUBLIC_KEY, der),
            EncodeConfig::new().set_line_ending(LineEnding::LF),
        ),
        algorithm,
        fingerprint: format!("sha256:{digest}"),
    })
}

/// The name of the algorithm `key` verifies.
pub(crate) fn algorithm_of(key: &CosignVerificationKey) -> &'static str {
    match key {
        CosignVerificationKey::ECDSA_P256_SHA256_ASN1(_) => "ecdsa-p256",
        CosignVerificationKey::ECDSA_P384_SHA384_ASN1(_) => "ecdsa-p384",
        CosignVerificationKey::ECDSA_P521_SHA512_ASN1(_) => "ecdsa-p521",
        CosignVerificationKey::ED25519(_) => "ed25519",
        CosignVerificationKey::RSA_PSS_SHA256(_) | CosignVerificationKey::RSA_PKCS1_SHA256(_) => {
            "rsa"
        }
    }
}

/// Whether `signature` over `message` was made with the PEM public key `pem`.
pub fn is_signed_with(pem: &str, signature: &[u8], message: &[u8]) -> bool {
    CosignVerificationKey::try_from_pem(pem.as_bytes()).is_ok_and(|key| {
        key.verify_signature(Signature::Raw(signature), message)
            .is_ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const P256: &str = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEJ0zV17pJY5lcrJjyWiPoGSBezCXX\n9NKV7UKHQjmSIIZk5UiVQtfrNu7xwUzjchFJsdPIttTevj4Rl8mmtquRLg==\n-----END PUBLIC KEY-----\n";
    const ED25519: &str = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAcbtMrd98KX/JTMRgmlHJOClJvVCAzZq+JnCNrqwRI88=\n-----END PUBLIC KEY-----\n";
    const SECP256K1: &str = "-----BEGIN PUBLIC KEY-----\nMFYwEAYHKoZIzj0CAQYFK4EEAAoDQgAEim6U1V0Q5tj9bpWOVYtqxJcxDzb0XaYR\nme2eCaiWFhRqN/F9fXC2Bq2Y5KhF+KlbZYIqxcpERrUg6BNkhHrj7Q==\n-----END PUBLIC KEY-----\n";

    #[test]
    fn describes_an_ecdsa_p256_key_by_its_algorithm_and_fingerprint() {
        assert_eq!(
            described(P256),
            Some(KeyDescription {
                key: P256.to_owned(),
                algorithm: "ecdsa-p256",
                fingerprint:
                    "sha256:921f1ae0c8e16057c4fd74ee4f55c678f5aece5f049b8ed4e6454e895f5a9577"
                        .to_owned(),
            })
        );
    }

    #[test]
    fn describes_an_ed25519_key_by_its_algorithm_and_fingerprint() {
        assert_eq!(
            described(ED25519),
            Some(KeyDescription {
                key: ED25519.to_owned(),
                algorithm: "ed25519",
                fingerprint:
                    "sha256:5f27ef5edc974d68d2b672dc936aa6537860ecf4f6b6c86fba97fd37c295c54f"
                        .to_owned(),
            })
        );
    }

    #[test]
    fn describes_no_key_of_a_kind_no_signature_is_verified_with() {
        assert_eq!(described(SECP256K1), None);
    }

    #[test]
    fn describes_no_text_that_is_no_key() {
        assert_eq!(described("not a key"), None);
    }

    #[test]
    fn describes_a_key_as_the_public_key_alone_whatever_surrounds_it() {
        let surrounded = format!("the release key\n{P256}and nothing else\n");

        assert_eq!(
            described(&surrounded).map(|description| description.key),
            Some(P256.to_owned())
        );
    }

    #[test]
    fn describes_a_text_of_several_blocks_by_the_first_as_a_signature_is_verified_with_it() {
        let first = described(P256).expect("a usable key");

        assert_eq!(described(&format!("{P256}{ED25519}")), Some(first));
    }

    #[test]
    fn declares_the_public_key_alone_from_a_text_naming_it() {
        let named = format!("the release key\n{P256}");

        assert_eq!(
            declared_key(&named).map(|description| description.key),
            Some(P256.to_owned())
        );
    }

    #[test]
    fn declares_no_key_from_a_text_of_two_blocks() {
        assert_eq!(declared_key(&format!("{P256}{ED25519}")), None);
    }

    #[test]
    fn declares_no_key_from_a_block_labelled_other_than_a_public_key() {
        let labelled = P256.replace("PUBLIC KEY", "CERTIFICATE");

        assert_eq!(declared_key(&labelled), None);
    }
}
