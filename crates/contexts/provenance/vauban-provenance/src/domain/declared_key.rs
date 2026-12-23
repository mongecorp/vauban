//! A public key a repository's trust declares: what kind it is, and its fingerprint.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest as _, Sha256};
use sigstore::crypto::{CosignVerificationKey, Signature};

/// What a declared key is, as the repository's page shows it beside the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyDescription {
    /// `ecdsa-p256`, `ecdsa-p384`, `ecdsa-p521`, `ed25519` or `rsa`.
    pub algorithm: &'static str,
    /// `sha256:` and the hex digest of the key's DER SubjectPublicKeyInfo.
    pub fingerprint: String,
}

/// What the PEM public key `pem` is; none for one no signature can be verified with.
pub fn described(pem: &str) -> Option<KeyDescription> {
    if pem.contains('\0') {
        return None;
    }
    let key = CosignVerificationKey::try_from_pem(pem.as_bytes()).ok()?;
    let algorithm = match key {
        CosignVerificationKey::ECDSA_P256_SHA256_ASN1(_) => "ecdsa-p256",
        CosignVerificationKey::ECDSA_P384_SHA384_ASN1(_) => "ecdsa-p384",
        CosignVerificationKey::ECDSA_P521_SHA512_ASN1(_) => "ecdsa-p521",
        CosignVerificationKey::ED25519(_) => "ed25519",
        CosignVerificationKey::RSA_PSS_SHA256(_) | CosignVerificationKey::RSA_PKCS1_SHA256(_) => {
            "rsa"
        }
    };
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .map(str::trim)
        .collect();
    let der = STANDARD.decode(body).ok()?;
    let digest: String = Sha256::digest(&der)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Some(KeyDescription {
        algorithm,
        fingerprint: format!("sha256:{digest}"),
    })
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
}
