//! When the kubelet, or a person at a terminal, asks a process to stop.

use tokio::signal::unix::{SignalKind, signal};

/// Resolves on SIGINT, or on the SIGTERM the kubelet sends before the grace period runs out,
/// caught from the moment this is called.
pub fn termination() -> impl Future<Output = ()> {
    let mut sigterm =
        signal(SignalKind::terminate()).expect("a Unix process may listen for SIGTERM");
    async move {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
}
