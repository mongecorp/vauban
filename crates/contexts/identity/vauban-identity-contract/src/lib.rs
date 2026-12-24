//! The vocabulary every context authorises and audits in, whichever adapter is wired.

mod audit;
mod authorisation;
mod caller;
mod decision;
#[cfg(feature = "decision-cases")]
pub mod decision_cases;
mod names;
mod token_secret;

pub use audit::{Audit, AuditCode, AuditError, AuditEvent, AuditTally};
pub use authorisation::{Authorisation, AuthorisationError, Reach};
pub use caller::{BasicCredentials, BasicSignIn, Caller, Identity, IdentityError, Sessions};
pub use decision::{Action, Decision, DecisionReference, Outcome, PrincipalId, Resource};
pub use names::PrincipalNames;
pub use token_secret::{EXCHANGE_THE_SECRET, is_token_secret};
