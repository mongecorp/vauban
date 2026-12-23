//! Among the verdict states of a page of artefacts, an attachment is told apart from what is judged.

use vauban_policy::application::AttachedStates;
use vauban_policy_contract::{HeldArtefact, VerdictState, VerdictStates, VerdictStatesUnavailable};
use vauban_storage::contract::Digest;

use crate::attached::Attached;

/// Every artefact refused, as if each were an image.
struct AllRefused;

impl VerdictStates for AllRefused {
    async fn of(
        &self,
        held: &[HeldArtefact],
    ) -> Result<Vec<VerdictState>, VerdictStatesUnavailable> {
        Ok(vec![VerdictState::NonCompliant; held.len()])
    }
}

fn digest(name: &str) -> Digest {
    format!("sha256:{name:0>64}").parse().expect("a digest")
}

fn held(name: &str) -> HeldArtefact {
    HeldArtefact {
        repository: "team/app".to_owned(),
        authority: uuid::Uuid::nil(),
        digest: digest(name).to_string(),
    }
}

#[tokio::test]
async fn an_attachment_is_attached_and_what_is_judged_keeps_its_state() {
    let states = AttachedStates {
        states: AllRefused,
        attachments: Attached(Some((digest("a"), digest("b")))),
    };

    let states = states
        .of(&[held("a"), held("c")])
        .await
        .expect("the states are readable");

    assert_eq!(states, [VerdictState::Attached, VerdictState::NonCompliant]);
}
