use vauban_policy::application::port::{Evidence, ProvenanceEvidence};
use vauban_policy::infrastructure::NothingVerified;
use vauban_provenance::contract::ProvenanceRead;
use vauban_provenance::contract::{SignatureShortfall, SignatureStanding};
use vauban_storage::contract::Digest;

#[tokio::test]
async fn nothing_is_verified_about_an_artefact_before_provenance_is_built() {
    let digest: Digest = format!("sha256:{}", "ab".repeat(32))
        .parse()
        .expect("a well-formed digest");
    assert_eq!(
        NothingVerified
            .of(&digest, "team/app", uuid::Uuid::nil())
            .await
            .unwrap(),
        Evidence {
            signature: SignatureStanding::Untrusted(SignatureShortfall::Unsigned),
            trusted_by: None,
            provenance: ProvenanceRead::Attached(Vec::new()),
            signed_index: None,
            index_provenances: vec![],
        }
    );
}
