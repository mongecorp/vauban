//! What is attached to an artefact: a supplied SBOM, its provenance and its levels.
#![no_main]

use libfuzzer_sys::fuzz_target;
use vauban_composition::domain::SuppliedClaims;
use vauban_provenance::domain::{LevelsClaim, ProvenanceClaim};
use vauban_storage::contract::Digest;

fuzz_target!(|document: &[u8]| {
    let subject = Digest::from_sha256(&[0; 32]);
    let _ = SuppliedClaims::read(document);
    let _ = ProvenanceClaim::read(document, &subject);
    let _ = LevelsClaim::read(document, &subject);
});
