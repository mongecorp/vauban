mod artefact_ingested;
mod cosign_tag_signatures;
pub mod http;
mod key_checks;
mod postgres;
mod signing_certificate;
mod sigstore_bundles;
mod stored_attestations;
mod trust_policies;
mod trust_root;

pub use artefact_ingested::{ArtefactIngestedHandler, PROVENANCE};
pub use cosign_tag_signatures::{
    MOST_SIGNATURES_UNDER_A_TAG, SignedLayer, signed_layer, signed_layers,
    tag_signature_is_signed_with, verify_tag_signature,
};
pub use key_checks::{
    KEY_CHECKS_PER_PAGE, KeyChecks, KeyChecksPageHandler, TrustChangedKeyChecksHandler,
};
pub use postgres::PostgresProvenance;
pub use sigstore_bundles::{
    MAX_BUNDLE_BYTES, SIGSTORE_PUBLIC_ROOT, SigstoreSignatures, bundle_is_signed_with,
    verify_attestation, verify_signature,
};
pub use stored_attestations::StoredAttestations;
pub use trust_policies::PostgresTrustPolicies;
pub use trust_root::{TrustRoot, UnusableTrustRoot};
