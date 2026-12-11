use std::fmt;
use std::str::FromStr;

/// The OCI content identifier of a blob: `sha256:` and 64 lowercase hex digits.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Digest {
    encoded: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DigestError {
    #[error("unsupported digest algorithm `{0}`")]
    UnsupportedAlgorithm(String),
    #[error("malformed digest `{0}`")]
    Malformed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("content does not match {expected}: it hashes to {actual}")]
pub struct DigestMismatch {
    pub expected: Digest,
    pub actual: Digest,
}

impl Digest {
    /// The digest of content whose SHA-256 hash is `bytes`.
    pub fn from_sha256(bytes: &[u8]) -> Self {
        let encoded = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        Self { encoded }
    }

    /// The hex part, without the algorithm.
    pub fn encoded(&self) -> &str {
        &self.encoded
    }
}

impl FromStr for Digest {
    type Err = DigestError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (algorithm, encoded) = text
            .split_once(':')
            .ok_or_else(|| DigestError::Malformed(text.to_owned()))?;
        if algorithm != "sha256" {
            return Err(DigestError::UnsupportedAlgorithm(algorithm.to_owned()));
        }
        let is_lowercase_hex = encoded
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        if encoded.len() != 64 || !is_lowercase_hex {
            return Err(DigestError::Malformed(text.to_owned()));
        }
        Ok(Self {
            encoded: encoded.to_owned(),
        })
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "sha256:{}", self.encoded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EMPTY: &str = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn reads_back_the_digest_it_was_given() {
        assert_eq!(EMPTY.parse::<Digest>().unwrap().to_string(), EMPTY);
    }

    #[test]
    fn refuses_an_algorithm_other_than_sha256() {
        let sha512 = format!("sha512:{}", "a".repeat(128));
        assert_eq!(
            sha512.parse::<Digest>(),
            Err(DigestError::UnsupportedAlgorithm("sha512".to_owned()))
        );
    }

    #[test]
    fn refuses_uppercase_hex() {
        let uppercase = EMPTY.to_uppercase().replace("SHA256", "sha256");
        assert!(matches!(
            uppercase.parse::<Digest>(),
            Err(DigestError::Malformed(_))
        ));
    }

    #[test]
    fn refuses_a_truncated_digest() {
        assert!(matches!(
            EMPTY[..70].parse::<Digest>(),
            Err(DigestError::Malformed(_))
        ));
    }

    #[test]
    fn refuses_a_digest_without_an_algorithm() {
        assert!(matches!(
            EMPTY[7..].parse::<Digest>(),
            Err(DigestError::Malformed(_))
        ));
    }
}
