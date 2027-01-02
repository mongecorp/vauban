//! The memory limit the kernel holds this container to, as its control group tells it.

use std::fs::read_to_string;

const LIMITS: [&str; 2] = [
    "/sys/fs/cgroup/memory.max",
    "/sys/fs/cgroup/memory/memory.limit_in_bytes",
];
/// What the first control groups write for no limit is above any machine's memory.
const NO_LIMIT: usize = 1 << 50;

/// The bytes this container may take; none when nothing limits it.
pub fn memory_limit() -> Option<usize> {
    LIMITS
        .iter()
        .find_map(|file| limit_in(&read_to_string(file).ok()?))
}

fn limit_in(written: &str) -> Option<usize> {
    written
        .trim()
        .parse()
        .ok()
        .filter(|limit| *limit < NO_LIMIT)
}

#[cfg(test)]
mod tests {
    use super::limit_in;

    #[test]
    fn reads_the_limit_a_control_group_sets() {
        assert_eq!(limit_in("536870912\n"), Some(512 * 1024 * 1024));
    }

    #[test]
    fn reads_no_limit_where_either_version_of_control_groups_sets_none() {
        assert_eq!(limit_in("max\n"), None);
        assert_eq!(limit_in("9223372036854771712\n"), None);
    }
}
