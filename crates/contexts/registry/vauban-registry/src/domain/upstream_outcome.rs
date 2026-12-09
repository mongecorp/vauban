/// What asking a remote's upstream came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamOutcome {
    Reached,
    Failed,
}
