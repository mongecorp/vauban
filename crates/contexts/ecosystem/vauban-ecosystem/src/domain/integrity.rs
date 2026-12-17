use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha512};

const SHA512: &str = "sha512-";

/// A tarball's Subresource Integrity, as npm writes it in `dist.integrity`: `sha512-<base64>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Integrity {
    written: String,
    digest: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{0}` is no sha512 integrity")]
pub struct InvalidIntegrity(pub String);

impl Integrity {
    /// Whether `tarball` hashes to it.
    pub fn is_of(&self, tarball: &[u8]) -> bool {
        Sha512::digest(tarball).as_slice() == self.digest
    }

    pub fn as_str(&self) -> &str {
        &self.written
    }
}

impl FromStr for Integrity {
    type Err = InvalidIntegrity;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let invalid = || InvalidIntegrity(text.to_owned());
        let encoded = text.strip_prefix(SHA512).ok_or_else(invalid)?;
        let digest = STANDARD.decode(encoded).map_err(|_| invalid())?;
        if digest.len() != Sha512::output_size() {
            return Err(invalid());
        }
        Ok(Self {
            written: text.to_owned(),
            digest,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `sha512-` and the base64 of the SHA-512 of `hello`.
    const OF_HELLO: &str = "sha512-m3HSJL1i83hdltRq0+o9czGb+8KJDKra4t/3JRlnPKcjI8PZm6XBHXx6zG4UuMXaDEZjR1wuXDre9G9zvN7AQw==";

    #[test]
    fn checks_the_tarball_it_was_computed_from() {
        let integrity: Integrity = OF_HELLO.parse().unwrap();

        assert!(integrity.is_of(b"hello"));
    }

    #[test]
    fn refuses_another_tarball() {
        let integrity: Integrity = OF_HELLO.parse().unwrap();

        assert!(!integrity.is_of(b"hello, world"));
    }

    #[test]
    fn keeps_the_integrity_exactly_as_written() {
        let integrity: Integrity = OF_HELLO.parse().unwrap();

        assert_eq!(integrity.as_str(), OF_HELLO);
    }

    #[test]
    fn refuses_an_integrity_of_another_algorithm() {
        assert!(
            "sha1-qvTGHdzF6KLavt4PO0gs2a6pQ00="
                .parse::<Integrity>()
                .is_err()
        );
    }

    #[test]
    fn refuses_an_integrity_that_is_no_sha512_digest() {
        assert!("sha512-bm90IGEgZGlnZXN0".parse::<Integrity>().is_err());
    }
}
