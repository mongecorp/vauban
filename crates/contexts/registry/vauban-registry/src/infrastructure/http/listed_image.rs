use serde::Serialize;
use utoipa::ToSchema;
use vauban_policy_contract::Unevaluable;

use crate::domain::{ListedManifest, UnjudgeableReason};

/// The manifest of a multi-arch image that a refusal is about.
#[derive(Debug, Serialize, ToSchema)]
pub struct ListedImageView {
    #[schema(example = "sha256:0d5f…")]
    digest: String,
    /// Absent when the image names no platform for it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "linux/arm64/v8")]
    platform: Option<String>,
}

impl From<ListedManifest> for ListedImageView {
    fn from(listed: ListedManifest) -> Self {
        Self {
            digest: listed.digest.to_string(),
            platform: listed.platform.map(|platform| {
                [
                    Some(platform.os),
                    Some(platform.architecture),
                    platform.variant,
                ]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join("/")
            }),
        }
    }
}

pub(super) fn reason_said(reason: UnjudgeableReason) -> &'static str {
    match reason {
        UnjudgeableReason::Unevaluable(why) => match why {
            Unevaluable::CompositionUnknown => "composition-unknown",
            Unevaluable::CompositionNotRecorded => "composition-not-recorded",
            Unevaluable::FindingsNotMatched => "findings-not-matched",
            Unevaluable::AttachmentsNotRead => "attachments-not-read",
            Unevaluable::CompositionGivenUp => "composition-given-up",
            Unevaluable::MatchingGivenUp => "matching-given-up",
            Unevaluable::CompositionPartial => "composition-partial",
            Unevaluable::ProvenanceUnverifiable => "provenance-unverifiable",
            Unevaluable::PolicyInputsUnavailable => "policy-inputs-unavailable",
        },
        UnjudgeableReason::ListsNoImage => "lists-no-image",
        UnjudgeableReason::ListsWhatIsNoImage => "lists-what-is-no-image",
        UnjudgeableReason::ListsWhatIsTooLarge => "lists-what-is-too-large",
        UnjudgeableReason::AttestationTooLarge => "attestation-too-large",
        UnjudgeableReason::AttestationsTooLarge => "attestations-too-large",
        UnjudgeableReason::ListsWhatIsNotHeld => "lists-what-is-not-held",
        UnjudgeableReason::BeingFetched => "being-fetched",
        UnjudgeableReason::TooManyFetchesWaiting => "too-many-fetches-waiting",
        UnjudgeableReason::CouldNotBeFetched => "could-not-be-fetched",
        UnjudgeableReason::NestsTooDeep => "nests-too-deep",
        UnjudgeableReason::ListsTooMany => "lists-too-many",
    }
}
