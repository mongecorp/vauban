//! Each artefact matching wrote again or whose provenance changed, and each artefact whose composition is unknown, is judged
//! where policy is enforced; a partial composition waits for its matching.

use std::sync::Mutex;

use serde_json::{Value, json};
use time::OffsetDateTime;
use vauban_composition::contract::{
    CompositionQuality, CompositionUndetermined, PartialReason, UnknownReason,
};
use vauban_outbox::Handler;
use vauban_policy::application::port::JudgeWhereEnforced;
use vauban_policy::application::{Rejudged, RejudgingError};
use vauban_policy::infrastructure::{
    CompositionUndeterminedHandler, FindingsMatchedHandler, ProvenanceChangedHandler,
};
use vauban_registry::contract::{ListingIndexes, PlacementsError};
use vauban_storage::contract::Digest;

const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// Remembers which artefacts it was asked to judge.
#[derive(Default)]
struct Judging(Mutex<Vec<String>>);

impl JudgeWhereEnforced for &Judging {
    async fn judge_where_enforced(
        &self,
        artefacts: &[String],
        _: OffsetDateTime,
    ) -> Result<Rejudged, RejudgingError> {
        self.0
            .lock()
            .expect("no test thread panics holding the judging")
            .extend_from_slice(artefacts);
        Ok(Rejudged {
            judged: artefacts.len(),
            unjudged: 0,
        })
    }
}

impl Judging {
    fn asked(&self) -> Vec<String> {
        self.0
            .lock()
            .expect("no test thread panics holding the judging")
            .clone()
    }
}

fn undetermined(quality: CompositionQuality) -> Value {
    serde_json::to_value(CompositionUndetermined {
        repository: "team/app".to_owned(),
        digest: DIGEST.to_owned(),
        facts_version: 1,
        quality,
    })
    .expect("an event serialises")
}

#[tokio::test]
async fn every_artefact_a_matching_wrote_is_judged_where_policy_is_enforced() {
    let judging = Judging::default();

    FindingsMatchedHandler::new(&judging)
        .handle(&json!({ "artefacts": [DIGEST, OTHER] }))
        .await
        .expect("the event is handled");

    assert_eq!(judging.asked(), [DIGEST, OTHER]);
}

/// Lists [`OTHER`] in an index whose digest is [`DIGEST`].
struct IndexListingOther;

impl ListingIndexes for IndexListingOther {
    async fn listing(
        &self,
        asked: &[(String, String)],
    ) -> Result<Vec<Vec<Digest>>, PlacementsError> {
        Ok(vec![Vec::new(); asked.len()])
    }

    async fn listed_by(&self, index: &Digest) -> Result<Vec<Digest>, PlacementsError> {
        Ok(if index.to_string() == DIGEST {
            vec![OTHER.parse().expect("a well-formed digest")]
        } else {
            Vec::new()
        })
    }
}

#[tokio::test]
async fn an_artefact_whose_provenance_changed_is_judged_where_policy_is_enforced() {
    let judging = Judging::default();

    ProvenanceChangedHandler::new(&judging, IndexListingOther)
        .handle(&json!({ "artefact": OTHER }))
        .await
        .expect("the event is handled");

    assert_eq!(judging.asked(), [OTHER]);
}

#[tokio::test]
async fn the_images_an_index_lists_are_judged_with_it_when_its_provenance_changed() {
    let judging = Judging::default();

    ProvenanceChangedHandler::new(&judging, IndexListingOther)
        .handle(&json!({ "artefact": DIGEST }))
        .await
        .expect("the event is handled");

    assert_eq!(judging.asked(), [DIGEST, OTHER]);
}

#[tokio::test]
async fn an_artefact_whose_composition_is_unknown_is_judged_where_policy_is_enforced() {
    let judging = Judging::default();
    let unknown = CompositionQuality::Unknown {
        reason: UnknownReason::NoPackageDatabase,
    };

    CompositionUndeterminedHandler::new(&judging)
        .handle(&undetermined(unknown))
        .await
        .expect("the event is handled");

    assert_eq!(judging.asked(), [DIGEST]);
}

#[tokio::test]
async fn an_artefact_whose_composition_is_partial_waits_for_its_matching() {
    let judging = Judging::default();
    let partial = CompositionQuality::Partial {
        reasons: vec![PartialReason {
            path: "var/lib/dpkg/status".to_owned(),
            detail: "a package entry could not be read".to_owned(),
        }],
    };

    CompositionUndeterminedHandler::new(&judging)
        .handle(&undetermined(partial))
        .await
        .expect("the event is handled");

    assert_eq!(judging.asked(), Vec::<String>::new());
}
