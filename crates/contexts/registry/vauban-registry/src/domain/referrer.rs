use std::collections::BTreeMap;

use vauban_storage::contract::Digest;

/// A manifest attached to a subject digest — a signature, an SBOM, an attestation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Referrer {
    pub digest: Digest,
    pub media_type: String,
    pub size: u64,
    pub artifact_type: Option<String>,
    pub annotations: BTreeMap<String, String>,
}

/// What a referrer says it holds, by its artifact type and its annotations alone: in the order
/// referrers are taken when not all of them are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReferrerKind {
    /// Or a Sigstore bundle that does not say what it holds.
    Signature,
    AttestationOrSbom,
    Other,
}

/// Every version of the Sigstore bundle's type starts so.
const SIGSTORE_BUNDLE: &str = "application/vnd.dev.sigstore.bundle";
/// Where cosign 3 says what a bundle states: its type is the same for all it writes.
const PREDICATE_TYPE: &str = "dev.sigstore.bundle.predicateType";
const COSIGN_SIGNATURE: &str = "https://sigstore.dev/cosign/sign/v1";
/// How the types cosign 2 gives a signature start.
const COSIGN_2_SIGNATURES: [&str; 2] = [
    "application/vnd.dev.cosign.artifact.sig.",
    "application/vnd.dev.cosign.simplesigning.",
];
/// How the types of an attestation or an SBOM start, whatever wrote it.
const ATTESTATIONS_AND_SBOMS: [&str; 5] = [
    "application/vnd.dev.cosign.",
    "application/vnd.dsse.envelope.",
    "application/vnd.in-toto+json",
    "application/vnd.cyclonedx",
    "application/spdx",
];

/// How the types of an SBOM start.
const SBOMS: [&str; 2] = ["application/vnd.cyclonedx", "application/spdx"];

impl Referrer {
    /// Whether it says it is an SBOM, which a signature of its own may vouch for.
    pub fn is_sbom(&self) -> bool {
        let artifact_type = self.artifact_type.as_deref().unwrap_or_default();
        SBOMS.iter().any(|kind| artifact_type.starts_with(kind))
    }

    pub fn kind(&self) -> ReferrerKind {
        let artifact_type = self.artifact_type.as_deref().unwrap_or_default();
        let starts_as = |types: &[&str]| types.iter().any(|kind| artifact_type.starts_with(kind));
        if artifact_type.starts_with(SIGSTORE_BUNDLE) {
            return match self.annotations.get(PREDICATE_TYPE) {
                Some(predicate) if predicate != COSIGN_SIGNATURE => ReferrerKind::AttestationOrSbom,
                _ => ReferrerKind::Signature,
            };
        }
        if starts_as(&COSIGN_2_SIGNATURES) {
            return ReferrerKind::Signature;
        }
        if starts_as(&ATTESTATIONS_AND_SBOMS) {
            return ReferrerKind::AttestationOrSbom;
        }
        ReferrerKind::Other
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind_of(artifact_type: Option<&str>, predicate: Option<&str>) -> ReferrerKind {
        let referrer = Referrer {
            digest: format!("sha256:{:0>64}", 1).parse().expect("a digest"),
            media_type: "application/vnd.oci.image.manifest.v1+json".to_owned(),
            size: 1,
            artifact_type: artifact_type.map(str::to_owned),
            annotations: predicate
                .map(|predicate| (PREDICATE_TYPE.to_owned(), predicate.to_owned()))
                .into_iter()
                .collect(),
        };
        referrer.kind()
    }

    const BUNDLE: Option<&str> = Some("application/vnd.dev.sigstore.bundle.v0.3+json");

    #[test]
    fn a_bundle_is_a_signature_where_it_says_so_or_does_not_say() {
        assert_eq!(
            [
                kind_of(BUNDLE, Some("https://sigstore.dev/cosign/sign/v1")),
                kind_of(BUNDLE, None),
            ],
            [ReferrerKind::Signature; 2]
        );
    }

    #[test]
    fn a_bundle_stating_anything_else_is_an_attestation() {
        assert_eq!(
            [
                kind_of(BUNDLE, Some("https://slsa.dev/provenance/v1")),
                kind_of(BUNDLE, Some("https://cyclonedx.org/bom")),
            ],
            [ReferrerKind::AttestationOrSbom; 2]
        );
    }

    #[test]
    fn a_signature_cosign_2_attached_is_a_signature() {
        let attached = Some("application/vnd.dev.cosign.artifact.sig.v1+json");

        assert_eq!(kind_of(attached, None), ReferrerKind::Signature);
    }

    #[test]
    fn an_attestation_or_an_sbom_is_one_whatever_wrote_it() {
        for artifact_type in [
            "application/vnd.in-toto+json",
            "application/vnd.dsse.envelope.v1+json",
            "application/vnd.dev.cosign.artifact.sbom.v1+json",
            "application/vnd.cyclonedx+json",
            "application/spdx+json",
        ] {
            let kind = kind_of(Some(artifact_type), None);
            assert_eq!(kind, ReferrerKind::AttestationOrSbom, "{artifact_type}");
        }
    }

    #[test]
    fn what_says_nothing_known_comes_last() {
        assert_eq!(
            [
                kind_of(Some("application/vnd.example.notes"), None),
                kind_of(None, None),
            ],
            [ReferrerKind::Other; 2]
        );
        assert!(ReferrerKind::Signature < ReferrerKind::AttestationOrSbom);
        assert!(ReferrerKind::AttestationOrSbom < ReferrerKind::Other);
    }
}
