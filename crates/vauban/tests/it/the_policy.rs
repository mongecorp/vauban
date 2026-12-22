//! The policy is one for the whole install, so specs that put one in force take turns.

use tokio::sync::{Mutex, MutexGuard};

static THE_POLICY: Mutex<()> = Mutex::const_new(());

/// This spec's turn with the policy, until the guard is dropped.
pub async fn turn() -> MutexGuard<'static, ()> {
    THE_POLICY.lock().await
}
