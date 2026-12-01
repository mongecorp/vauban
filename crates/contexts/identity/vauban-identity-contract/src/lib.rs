//! The vocabulary every context authorises and audits in, whichever adapter is wired (SAD §4.6).

mod audit;
mod decision;

pub use audit::{Audit, AuditCode, AuditError, AuditEvent};
pub use decision::{Action, Decision, DecisionReference, Outcome, PrincipalId, Resource};
