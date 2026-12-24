use vauban_identity_contract::{Audit, AuditCode, AuditEvent, Decision, PrincipalId};

/// A principal whose account has just come into use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Arrival {
    pub principal: PrincipalId,
    /// Whether the declaration last applied named them for grants, now theirs.
    pub has_received_grants: bool,
}

/// Records that the arrival received what was declared for it, if it did, against the decision that
/// let it in; an audit write never fails the arrival.
pub(super) async fn record_received(audit: &impl Audit, decision: &Decision, arrival: Arrival) {
    if !arrival.has_received_grants {
        return;
    }
    let event = AuditEvent {
        code: AuditCode::DeclaredGrantsReceived,
        artefact: None,
        principal: Some(arrival.principal),
        waiver: None,
        token: None,
        package: None,
        tag: None,
        version: None,
    };
    if let Err(error) = audit.record(decision, event).await {
        tracing::error!(%error, "the grants an arrival received could not be audited");
    }
}
