//! The hashes an npm upstream lists for a version's tarball, and the check a fetched tarball
//! passes before it is kept: the strongest hash listed decides.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

/// The hash algorithms npm's integrity names, weakest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Algorithm {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Algorithm {
    fn named(name: &str) -> Option<Self> {
        match name {
            "sha1" => Some(Self::Sha1),
            "sha256" => Some(Self::Sha256),
            "sha384" => Some(Self::Sha384),
            "sha512" => Some(Self::Sha512),
            _ => None,
        }
    }

    fn digest(self, bytes: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => Sha1::digest(bytes).to_vec(),
            Self::Sha256 => Sha256::digest(bytes).to_vec(),
            Self::Sha384 => Sha384::digest(bytes).to_vec(),
            Self::Sha512 => Sha512::digest(bytes).to_vec(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamIntegrity {
    /// As upstream wrote it, served while the tarball is not kept.
    integrity: Option<String>,
    hashes: Vec<(Algorithm, Vec<u8>)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IntegrityRefused {
    #[error("the tarball does not match the strongest hash its upstream lists")]
    Mismatch,
    #[error("its upstream lists no hash of the tarball this registry knows")]
    Unlisted,
}

impl UpstreamIntegrity {
    /// The hashes a version's `dist.integrity` and `dist.shasum` list.
    pub fn listed(integrity: Option<&str>, shasum: Option<&str>) -> Self {
        let mut hashes: Vec<(Algorithm, Vec<u8>)> = integrity
            .unwrap_or_default()
            .split_whitespace()
            .filter_map(subresource_hash)
            .collect();
        hashes.extend(shasum.and_then(hex).map(|sha1| (Algorithm::Sha1, sha1)));
        Self {
            integrity: integrity.map(str::to_owned),
            hashes,
        }
    }

    /// The sha512 integrity to keep for `tarball`, once it matches the strongest hash listed.
    pub fn verify(&self, tarball: &[u8]) -> Result<String, IntegrityRefused> {
        let strongest = self
            .hashes
            .iter()
            .map(|(algorithm, _)| *algorithm)
            .max()
            .ok_or(IntegrityRefused::Unlisted)?;
        let computed = strongest.digest(tarball);
        let is_listed = self
            .hashes
            .iter()
            .any(|(algorithm, hash)| *algorithm == strongest && *hash == computed);
        if !is_listed {
            return Err(IntegrityRefused::Mismatch);
        }
        Ok(format!(
            "sha512-{}",
            STANDARD.encode(Algorithm::Sha512.digest(tarball))
        ))
    }

    /// The sha512 it lists, as an integrity; none when it lists none.
    pub fn sha512(&self) -> Option<String> {
        self.hashes
            .iter()
            .find(|(algorithm, _)| *algorithm == Algorithm::Sha512)
            .map(|(_, hash)| format!("sha512-{}", STANDARD.encode(hash)))
    }

    /// The integrity a client checks the tarball against before this registry keeps it.
    pub fn served(&self) -> Option<String> {
        if let Some(integrity) = &self.integrity {
            return Some(integrity.clone());
        }
        self.hashes
            .iter()
            .find(|(algorithm, _)| *algorithm == Algorithm::Sha1)
            .map(|(_, sha1)| format!("sha1-{}", STANDARD.encode(sha1)))
    }
}

/// One `algorithm-base64` entry of a subresource integrity, its options ignored.
fn subresource_hash(entry: &str) -> Option<(Algorithm, Vec<u8>)> {
    let (algorithm, rest) = entry.split_once('-')?;
    let encoded = rest.split('?').next()?;
    Some((Algorithm::named(algorithm)?, STANDARD.decode(encoded).ok()?))
}

fn hex(text: &str) -> Option<Vec<u8>> {
    text.len()
        .is_multiple_of(2)
        .then(|| {
            (0..text.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
                .collect()
        })
        .flatten()
}

#[cfg(test)]
mod tests {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use sha1::Sha1;
    use sha2::{Digest, Sha256, Sha512};

    use super::*;

    const TARBALL: &[u8] = b"left-pad 1.0.0";

    fn sri<D: Digest>(algorithm: &str, bytes: &[u8]) -> String {
        format!("{algorithm}-{}", STANDARD.encode(D::digest(bytes)))
    }

    fn shasum(bytes: &[u8]) -> String {
        Sha1::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    #[test]
    fn keeps_a_tarball_whose_sha512_matches_with_that_integrity() {
        let sha512 = sri::<Sha512>("sha512", TARBALL);
        let listed = UpstreamIntegrity::listed(Some(&sha512), Some(&shasum(TARBALL)));

        assert_eq!(listed.verify(TARBALL), Ok(sha512));
    }

    #[test]
    fn refuses_a_tarball_whose_sha512_differs_though_its_shasum_matches() {
        let other = sri::<Sha512>("sha512", b"another tarball");
        let listed = UpstreamIntegrity::listed(Some(&other), Some(&shasum(TARBALL)));

        assert_eq!(listed.verify(TARBALL), Err(IntegrityRefused::Mismatch));
    }

    #[test]
    fn decides_by_the_strongest_hash_an_integrity_lists() {
        let integrity = format!(
            "{} {}",
            sri::<Sha256>("sha256", TARBALL),
            sri::<Sha512>("sha512", b"another tarball")
        );
        let listed = UpstreamIntegrity::listed(Some(&integrity), None);

        assert_eq!(listed.verify(TARBALL), Err(IntegrityRefused::Mismatch));
    }

    #[test]
    fn keeps_the_sha512_it_computes_for_a_version_listing_only_a_shasum() {
        let listed = UpstreamIntegrity::listed(None, Some(&shasum(TARBALL)));

        assert_eq!(listed.verify(TARBALL), Ok(sri::<Sha512>("sha512", TARBALL)));
    }

    #[test]
    fn refuses_a_tarball_whose_shasum_differs() {
        let listed = UpstreamIntegrity::listed(None, Some(&shasum(b"another tarball")));

        assert_eq!(listed.verify(TARBALL), Err(IntegrityRefused::Mismatch));
    }

    #[test]
    fn refuses_a_version_listing_no_hash_it_knows() {
        let listed = UpstreamIntegrity::listed(Some("md5-AAAA"), None);

        assert_eq!(listed.verify(TARBALL), Err(IntegrityRefused::Unlisted));
    }

    #[test]
    fn serves_the_integrity_upstream_lists() {
        let sha512 = sri::<Sha512>("sha512", TARBALL);

        assert_eq!(
            UpstreamIntegrity::listed(Some(&sha512), None).served(),
            Some(sha512)
        );
    }

    #[test]
    fn serves_a_shasum_alone_as_a_sha1_integrity() {
        assert_eq!(
            UpstreamIntegrity::listed(None, Some(&shasum(TARBALL))).served(),
            Some(sri::<Sha1>("sha1", TARBALL))
        );
    }

    #[test]
    fn names_the_sha512_an_integrity_lists_among_its_hashes() {
        let sha512 = sri::<Sha512>("sha512", TARBALL);
        let integrity = format!("{} {sha512}", sri::<Sha256>("sha256", TARBALL));

        assert_eq!(
            UpstreamIntegrity::listed(Some(&integrity), None).sha512(),
            Some(sha512)
        );
    }

    #[test]
    fn names_no_sha512_for_a_version_listing_only_a_shasum() {
        assert_eq!(
            UpstreamIntegrity::listed(None, Some(&shasum(TARBALL))).sha512(),
            None
        );
    }
}
