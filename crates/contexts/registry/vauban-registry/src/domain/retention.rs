use std::time::Duration;

use vauban_storage::contract::Digest;

use super::RepositoryRules;

const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// A manifest a repository holds, as retention weighs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldManifest {
    pub digest: Digest,
    /// How long ago it was pushed.
    pub age: Duration,
    /// Another manifest of the repository lists it, as an index lists its platforms.
    pub is_referenced: bool,
}

/// The manifests no retention rule keeps: older than `keep-days` and beyond the `keep-last` most
/// recent alike, and listed by no other manifest. Without a retention rule, nothing expires (VFR-6).
pub fn expired(rules: RepositoryRules, mut held: Vec<HeldManifest>) -> Vec<Digest> {
    if rules.keep_days.is_none() && rules.keep_last.is_none() {
        return Vec::new();
    }
    held.sort_by_key(|manifest| manifest.age);
    let keep_last = rules.keep_last.map_or(0, |count| count as usize);
    let is_recent = |manifest: &HeldManifest| {
        rules
            .keep_days
            .is_some_and(|days| manifest.age < DAY * days)
    };
    held.into_iter()
        .enumerate()
        .filter(|(rank, manifest)| {
            *rank >= keep_last && !is_recent(manifest) && !manifest.is_referenced
        })
        .map(|(_, manifest)| manifest.digest)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(seed: u8) -> Digest {
        format!("sha256:{}", format!("{seed:02x}").repeat(32))
            .parse()
            .unwrap()
    }

    fn held(seed: u8, days_old: u64) -> HeldManifest {
        HeldManifest {
            digest: digest(seed),
            age: DAY * days_old as u32,
            is_referenced: false,
        }
    }

    fn rules(text: &str) -> RepositoryRules {
        text.parse().unwrap()
    }

    #[test]
    fn nothing_expires_without_a_retention_rule() {
        assert!(expired(rules(""), vec![held(1, 400)]).is_empty());
    }

    #[test]
    fn expires_what_was_pushed_before_the_kept_days() {
        let held = vec![held(1, 40), held(2, 10)];
        assert_eq!(expired(rules("keep-days=30"), held), [digest(1)]);
    }

    #[test]
    fn keeps_the_most_recently_pushed_and_expires_the_rest() {
        let held = vec![held(1, 3), held(2, 1), held(3, 2)];
        assert_eq!(expired(rules("keep-last=2"), held), [digest(1)]);
    }

    #[test]
    fn keeps_what_either_rule_keeps() {
        let held = vec![held(1, 50), held(2, 20), held(3, 5)];
        assert_eq!(
            expired(rules("keep-days=30;keep-last=1"), held),
            [digest(1)]
        );
    }

    #[test]
    fn never_expires_a_manifest_another_one_lists() {
        let platform = HeldManifest {
            is_referenced: true,
            ..held(1, 90)
        };
        assert!(expired(rules("keep-days=30"), vec![platform]).is_empty());
    }
}
