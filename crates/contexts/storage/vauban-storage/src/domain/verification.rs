use sha2::{Digest as _, Sha256};

use super::Digest;

/// Hashes content as it streams past and judges it against the digest it claims.
pub struct ContentVerifier {
    expected: Digest,
    hasher: Sha256,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("content does not match {expected}: it hashes to {actual}")]
pub struct DigestMismatch {
    pub expected: Digest,
    pub actual: Digest,
}

impl ContentVerifier {
    pub fn new(expected: &Digest) -> Self {
        Self {
            expected: expected.clone(),
            hasher: Sha256::new(),
        }
    }

    pub fn update(&mut self, chunk: &[u8]) {
        self.hasher.update(chunk);
    }

    pub fn finish(self) -> Result<(), DigestMismatch> {
        let actual = Digest::from_sha256(&self.hasher.finalize());
        if actual == self.expected {
            return Ok(());
        }
        Err(DigestMismatch {
            expected: self.expected,
            actual,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HELLO: &str = "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

    #[test]
    fn accepts_content_streamed_in_pieces_that_hashes_to_its_digest() {
        let mut verifier = ContentVerifier::new(&HELLO.parse().unwrap());
        verifier.update(b"hel");
        verifier.update(b"lo");
        assert_eq!(verifier.finish(), Ok(()));
    }

    #[test]
    fn names_both_digests_when_the_content_does_not_match() {
        let mut verifier = ContentVerifier::new(&HELLO.parse().unwrap());
        verifier.update(b"hullo");
        let mismatch = verifier.finish().unwrap_err();
        assert_eq!(mismatch.expected.to_string(), HELLO);
        assert_ne!(mismatch.actual, mismatch.expected);
    }
}
