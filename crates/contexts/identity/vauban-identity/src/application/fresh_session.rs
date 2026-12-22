use vauban_identity_contract::{Audit, AuditCode, AuditEvent, Decision};

use super::HeldSession;
use crate::domain::SECOND_STEP_FRESHNESS;

/// What can prove a session afresh, for the principal it belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Proofs {
    pub totp: bool,
    pub passkey: bool,
    pub password: bool,
    pub provider: bool,
}

/// An action that outlives the session, or widens who may act, refused until the session is
/// proven again by one of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the session must be proven afresh")]
pub struct FreshProofRequired(pub Proofs);

/// Passes a session proven in the last five minutes.
pub fn require_fresh_session(session: &HeldSession) -> Result<(), FreshProofRequired> {
    if session
        .proven_age
        .is_some_and(|age| age < SECOND_STEP_FRESHNESS)
    {
        return Ok(());
    }
    Err(FreshProofRequired(proofs_for(session)))
}

fn proofs_for(session: &HeldSession) -> Proofs {
    if session.is_provider_principal {
        return Proofs {
            provider: true,
            ..Proofs::default()
        };
    }
    let held = session.held_factors;
    Proofs {
        totp: held.totp,
        passkey: held.passkey,
        password: !held.holds_any(),
        provider: false,
    }
}

/// Passes a fresh session; otherwise records the refusal against the decision that allowed the
/// action, so the record names what was refused.
pub(super) async fn refuse_unless_fresh(
    session: &HeldSession,
    decision: &Decision,
    audit: &impl Audit,
) -> Result<(), FreshProofRequired> {
    let Err(refusal) = require_fresh_session(session) else {
        return Ok(());
    };
    let event = AuditEvent {
        code: AuditCode::FreshProofRequired,
        artefact: None,
        principal: Some(decision.actor()),
        waiver: None,
        token: None,
        package: None,
        tag: None,
        version: None,
    };
    if let Err(error) = audit.record(decision, event).await {
        tracing::error!(%error, "a refusal for want of a fresh proof could not be audited");
    }
    Err(refusal)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use vauban_identity_contract::PrincipalId;

    use super::*;
    use crate::application::{HeldFactorKinds, SignedInPrincipal};

    fn session(proven: Option<u64>, held: HeldFactorKinds, is_provider: bool) -> HeldSession {
        HeldSession {
            principal: SignedInPrincipal {
                id: PrincipalId::from_uuid(uuid::Uuid::now_v7()),
                name: "quinn".parse().expect("a valid name"),
            },
            age: Duration::from_secs(600),
            idle: Duration::ZERO,
            proven_age: proven.map(Duration::from_secs),
            held_factors: held,
            is_provider_principal: is_provider,
            re_enrolment: None,
        }
    }

    const NONE: HeldFactorKinds = HeldFactorKinds {
        totp: false,
        passkey: false,
    };

    #[test]
    fn passes_a_session_proven_within_five_minutes() {
        assert_eq!(
            require_fresh_session(&session(Some(299), NONE, false)),
            Ok(())
        );
    }

    #[test]
    fn refuses_a_session_proven_five_minutes_ago() {
        assert!(require_fresh_session(&session(Some(300), NONE, false)).is_err());
    }

    #[test]
    fn refuses_a_session_never_proven() {
        assert!(require_fresh_session(&session(None, NONE, false)).is_err());
    }

    #[test]
    fn offers_the_password_to_a_principal_holding_no_second_factor() {
        let refusal = require_fresh_session(&session(None, NONE, false));

        assert_eq!(
            refusal,
            Err(FreshProofRequired(Proofs {
                password: true,
                ..Proofs::default()
            }))
        );
    }

    #[test]
    fn offers_the_second_factors_held_and_never_the_password() {
        let held = HeldFactorKinds {
            totp: true,
            passkey: true,
        };

        let refusal = require_fresh_session(&session(None, held, false));

        assert_eq!(
            refusal,
            Err(FreshProofRequired(Proofs {
                totp: true,
                passkey: true,
                ..Proofs::default()
            }))
        );
    }

    #[test]
    fn offers_a_provider_principal_its_provider_alone() {
        let refusal = require_fresh_session(&session(None, NONE, true));

        assert_eq!(
            refusal,
            Err(FreshProofRequired(Proofs {
                provider: true,
                ..Proofs::default()
            }))
        );
    }
}
