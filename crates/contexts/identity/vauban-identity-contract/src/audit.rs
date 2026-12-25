use std::future::Future;

use time::OffsetDateTime;
use vauban_storage_contract::Digest;

use crate::{Decision, PrincipalId};

/// What happened, from an enumerated set: never free text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuditCode {
    AccessEnded,
    AccessRestored,
    DeclaredGrantsReceived,
    /// The token named is no longer declared, and ends a day after the record at the latest.
    DeclaredTokenEndsInADay,
    DeclaredTokenReceived,
    /// The token named was revoked, and a Secret still holds it.
    DeclaredTokenRefused,
    EnforcementDisabled,
    EnforcementEnabled,
    FreshProofRequired,
    InstallRightGiven,
    InstallRightTakenBack,
    InvitationAccepted,
    InvitationIssued,
    InvitationWithdrawn,
    ManifestDeleted,
    ManifestExpired,
    MembersChanged,
    PackageDeprecated,
    PackageRepublishRefused,
    PackageTagRemoved,
    PackageTagSet,
    PackageUndeprecated,
    PasskeyEnrolled,
    PasskeyRemoved,
    PasskeyRenamed,
    PasskeyUsed,
    PasswordResetIssued,
    PasswordResetUsed,
    PasswordResetWithdrawn,
    PolicyImported,
    Promoted,
    PromotionRefused,
    PullRefused,
    RepositoryDeclaredItself,
    RepositoryRetired,
    RepositoryUnretired,
    ProviderPrincipalCreated,
    ProviderSignInRefused,
    RecoveryCodeUsed,
    RecoveryCodesIssued,
    SecondFactorsLeftToEach,
    SecondFactorsRequired,
    SecondFactorsReset,
    ServiceAccountDeclared,
    SessionProofRefused,
    SessionProvenByPassword,
    SessionProvenByTotp,
    SignUpApproved,
    SignUpDeclined,
    SignUpRequested,
    TagFollowedUpstream,
    TagMoveRefused,
    TotpEnrolled,
    TotpRemoved,
    TotpRenamed,
    TrustPolicyDeclared,
    UpstreamChanged,
    WaiverExpired,
    WaiverGranted,
    WaiverRefused,
    WaiverRevoked,
}

impl AuditCode {
    pub fn code(&self) -> &'static str {
        match self {
            Self::AccessEnded => "access_ended",
            Self::AccessRestored => "access_restored",
            Self::DeclaredGrantsReceived => "declared_grants_received",
            Self::DeclaredTokenEndsInADay => "declared_token_ends_in_a_day",
            Self::DeclaredTokenReceived => "declared_token_received",
            Self::DeclaredTokenRefused => "declared_token_refused",
            Self::EnforcementDisabled => "enforcement_disabled",
            Self::EnforcementEnabled => "enforcement_enabled",
            Self::FreshProofRequired => "fresh_proof_required",
            Self::InstallRightGiven => "install_right_given",
            Self::InstallRightTakenBack => "install_right_taken_back",
            Self::InvitationAccepted => "invitation_accepted",
            Self::InvitationIssued => "invitation_issued",
            Self::InvitationWithdrawn => "invitation_withdrawn",
            Self::ManifestDeleted => "manifest_deleted",
            Self::ManifestExpired => "manifest_expired",
            Self::MembersChanged => "members_changed",
            Self::PackageDeprecated => "package_deprecated",
            Self::PackageRepublishRefused => "package_republish_refused",
            Self::PackageTagRemoved => "package_tag_removed",
            Self::PackageTagSet => "package_tag_set",
            Self::PackageUndeprecated => "package_undeprecated",
            Self::PasskeyEnrolled => "passkey_enrolled",
            Self::PasskeyRemoved => "passkey_removed",
            Self::PasskeyRenamed => "passkey_renamed",
            Self::PasskeyUsed => "passkey_used",
            Self::PasswordResetIssued => "password_reset_issued",
            Self::PasswordResetUsed => "password_reset_used",
            Self::PasswordResetWithdrawn => "password_reset_withdrawn",
            Self::PolicyImported => "policy_imported",
            Self::Promoted => "promoted",
            Self::PromotionRefused => "promotion_refused",
            Self::PullRefused => "pull_refused",
            Self::RepositoryDeclaredItself => "repository_declared_itself",
            Self::RepositoryRetired => "repository_retired",
            Self::RepositoryUnretired => "repository_unretired",
            Self::ProviderPrincipalCreated => "provider_principal_created",
            Self::ProviderSignInRefused => "provider_sign_in_refused",
            Self::RecoveryCodeUsed => "recovery_code_used",
            Self::RecoveryCodesIssued => "recovery_codes_issued",
            Self::SecondFactorsLeftToEach => "second_factors_left_to_each",
            Self::SecondFactorsRequired => "second_factors_required",
            Self::SecondFactorsReset => "second_factors_reset",
            Self::ServiceAccountDeclared => "service_account_declared",
            Self::SessionProofRefused => "session_proof_refused",
            Self::SessionProvenByPassword => "session_proven_by_password",
            Self::SessionProvenByTotp => "session_proven_by_totp",
            Self::SignUpApproved => "sign_up_approved",
            Self::SignUpDeclined => "sign_up_declined",
            Self::SignUpRequested => "sign_up_requested",
            Self::TagFollowedUpstream => "tag_followed_upstream",
            Self::TagMoveRefused => "tag_move_refused",
            Self::TotpEnrolled => "totp_enrolled",
            Self::TotpRemoved => "totp_removed",
            Self::TotpRenamed => "totp_renamed",
            Self::TrustPolicyDeclared => "trust_policy_declared",
            Self::UpstreamChanged => "upstream_changed",
            Self::WaiverExpired => "waiver_expired",
            Self::WaiverGranted => "waiver_granted",
            Self::WaiverRefused => "waiver_refused",
            Self::WaiverRevoked => "waiver_revoked",
        }
    }
}

/// An event to record against the decision that allowed or refused it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    pub code: AuditCode,
    pub artefact: Option<Digest>,
    /// The principal acted on, for an event about one.
    pub principal: Option<PrincipalId>,
    /// The waiver acted on, for an event about one.
    pub waiver: Option<uuid::Uuid>,
    /// The Vauban token the actor presented, for an action taken through one, or the one acted on.
    pub token: Option<uuid::Uuid>,
    /// The package acted on, as its ecosystem names it, for an event about one.
    pub package: Option<String>,
    /// The tag acted on, for an event about one.
    pub tag: Option<String>,
    /// The version of `package` acted on, for an event about one.
    pub version: Option<String>,
}

/// The append-only record of who did what, on whose authority, and how it ended.
pub trait Audit: Send + Sync {
    /// Takes the decision, so nothing is recorded that was never decided.
    fn record(
        &self,
        decision: &Decision,
        event: AuditEvent,
    ) -> impl Future<Output = Result<(), AuditError>> + Send;
}

/// How often one event was recorded, for the figures shown to an install administrator.
pub trait AuditTally: Send + Sync {
    fn count(
        &self,
        code: AuditCode,
        since: OffsetDateTime,
    ) -> impl Future<Output = Result<u64, AuditError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("the audit record is unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}
