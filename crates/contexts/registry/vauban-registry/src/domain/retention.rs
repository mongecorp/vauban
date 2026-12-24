use std::collections::{HashMap, HashSet};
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
    /// The manifests it lists, as an index lists its platforms.
    pub lists: Vec<Digest>,
    /// The manifests it is attached to: its subject, or the image a tag such as `sha256-….sig`
    /// names.
    pub attached_to: Vec<Digest>,
    pub is_tagged: bool,
}

/// The manifests no retention rule keeps, each before the ones it lists and those attached to it.
/// An image is a manifest no other held manifest lists and attached to none: `keep-last` counts
/// images, tagged ones first, then most recent first, and `keep-days` keeps the recent ones. A kept
/// image keeps what it lists and what is attached to it, all the way down; an attachment whose image
/// is not held counts as no image, and only `keep-days` expires it. An untagged manifest nothing
/// lists, pushed within `grace`, is kept as part of a push and counts as no image. Without a
/// retention rule, nothing expires.
pub fn expired(
    grace: Duration,
    rules: RepositoryRules,
    held: &[HeldManifest],
) -> Vec<&HeldManifest> {
    if rules.keep_days.is_none() && rules.keep_last.is_none() {
        return Vec::new();
    }
    let is_recent = |manifest: &HeldManifest| {
        rules
            .keep_days
            .is_some_and(|days| manifest.age < DAY * days)
    };
    let digests: HashSet<&Digest> = held.iter().map(|manifest| &manifest.digest).collect();
    let listed: HashSet<&Digest> = held.iter().flat_map(|manifest| &manifest.lists).collect();
    let is_attached = |manifest: &HeldManifest| !manifest.attached_to.is_empty();
    let is_attached_to_held =
        |manifest: &HeldManifest| manifest.attached_to.iter().any(|to| digests.contains(to));
    let is_being_pushed = |manifest: &HeldManifest| !manifest.is_tagged && manifest.age < grace;
    let (being_pushed, mut images): (Vec<&HeldManifest>, Vec<&HeldManifest>) = held
        .iter()
        .filter(|manifest| !listed.contains(&manifest.digest) && !is_attached(manifest))
        .partition(|manifest| is_being_pushed(manifest));
    images.sort_by_key(|image| (!image.is_tagged, image.age));
    let keep_last = rules.keep_last.map_or(0, |count| count as usize);
    let kept_images = images
        .into_iter()
        .enumerate()
        .filter(|(rank, image)| *rank < keep_last || is_recent(image))
        .map(|(_, image)| &image.digest);
    let unheld_attachments = held
        .iter()
        .filter(|manifest| is_attached(manifest) && !is_attached_to_held(manifest))
        .filter(|attachment| rules.keep_days.is_none() || is_recent(attachment))
        .map(|attachment| &attachment.digest);
    let being_pushed = being_pushed.into_iter().map(|manifest| &manifest.digest);
    let kept = kept_with_what_they_hold(
        held,
        kept_images.chain(unheld_attachments).chain(being_pushed),
    );
    let expiring: Vec<&HeldManifest> = held
        .iter()
        .filter(|manifest| !kept.contains(&manifest.digest))
        .collect();
    holders_first(expiring)
}

/// `expiring`, each manifest before the ones it lists and those attached to it. Where attachments
/// go round in a circle, before the ones it lists alone.
fn holders_first(expiring: Vec<&HeldManifest>) -> Vec<&HeldManifest> {
    let attached = expiring
        .iter()
        .flat_map(|manifest| manifest.attached_to.iter().map(|to| (to, &manifest.digest)));
    let mut ordered = in_order(&expiring, listed_by(&expiring).chain(attached));
    if ordered.len() < expiring.len() {
        let placed: HashSet<&Digest> = ordered.iter().map(|manifest| &manifest.digest).collect();
        let circling: Vec<&HeldManifest> = expiring
            .into_iter()
            .filter(|manifest| !placed.contains(&manifest.digest))
            .collect();
        ordered.extend(in_order(&circling, listed_by(&circling)));
    }
    ordered
}

/// Each manifest of `listers` with each it lists.
fn listed_by<'a>(listers: &[&'a HeldManifest]) -> impl Iterator<Item = (&'a Digest, &'a Digest)> {
    listers.iter().flat_map(|manifest| {
        manifest
            .lists
            .iter()
            .map(|listed| (&manifest.digest, listed))
    })
}

/// `manifests`, the first of each of `pairs` before its second; those in a circle, and what comes
/// after them, are left out.
fn in_order<'a>(
    manifests: &[&'a HeldManifest],
    pairs: impl Iterator<Item = (&'a Digest, &'a Digest)>,
) -> Vec<&'a HeldManifest> {
    let by_digest: HashMap<&Digest, &HeldManifest> = manifests
        .iter()
        .map(|manifest| (&manifest.digest, *manifest))
        .collect();
    let mut following: HashMap<&Digest, Vec<&Digest>> = HashMap::new();
    let mut waited_for: HashMap<&Digest, usize> = HashMap::new();
    for (first, second) in pairs.filter(|(first, _)| by_digest.contains_key(first)) {
        following.entry(first).or_default().push(second);
        *waited_for.entry(second).or_default() += 1;
    }
    let mut ready: Vec<&HeldManifest> = manifests
        .iter()
        .copied()
        .filter(|manifest| !waited_for.contains_key(&manifest.digest))
        .rev()
        .collect();
    let mut ordered = Vec::with_capacity(manifests.len());
    while let Some(manifest) = ready.pop() {
        ordered.push(manifest);
        for next in following.get(&manifest.digest).into_iter().flatten() {
            let Some(count) = waited_for.get_mut(next) else {
                continue;
            };
            *count -= 1;
            if *count == 0
                && let Some(next) = by_digest.get(next)
            {
                ready.push(next);
            }
        }
    }
    ordered
}

/// `roots`, and every manifest they list or that is attached to them, all the way down.
fn kept_with_what_they_hold<'a>(
    held: &'a [HeldManifest],
    roots: impl Iterator<Item = &'a Digest>,
) -> HashSet<&'a Digest> {
    let by_digest: HashMap<&Digest, &HeldManifest> = held
        .iter()
        .map(|manifest| (&manifest.digest, manifest))
        .collect();
    let mut attachments: HashMap<&Digest, Vec<&Digest>> = HashMap::new();
    for manifest in held {
        for subject in &manifest.attached_to {
            attachments
                .entry(subject)
                .or_default()
                .push(&manifest.digest);
        }
    }
    let mut kept = HashSet::new();
    let mut waiting: Vec<&Digest> = roots.collect();
    while let Some(digest) = waiting.pop() {
        if !kept.insert(digest) {
            continue;
        }
        if let Some(manifest) = by_digest.get(digest) {
            waiting.extend(
                manifest
                    .lists
                    .iter()
                    .filter(|listed| by_digest.contains_key(listed)),
            );
        }
        waiting.extend(attachments.get(digest).into_iter().flatten());
    }
    kept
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
            lists: vec![],
            attached_to: vec![],
            is_tagged: true,
        }
    }

    fn untagged(seed: u8, days_old: u64) -> HeldManifest {
        HeldManifest {
            is_tagged: false,
            ..held(seed, days_old)
        }
    }

    fn listing(seed: u8, days_old: u64, listed: &[u8]) -> HeldManifest {
        HeldManifest {
            lists: listed.iter().copied().map(digest).collect(),
            ..held(seed, days_old)
        }
    }

    fn attached(seed: u8, days_old: u64, to: u8) -> HeldManifest {
        HeldManifest {
            attached_to: vec![digest(to)],
            ..held(seed, days_old)
        }
    }

    const GRACE: Duration = DAY;

    fn expired(grace: Duration, rules: RepositoryRules, held: Vec<HeldManifest>) -> Vec<Digest> {
        super::expired(grace, rules, &held)
            .into_iter()
            .map(|manifest| manifest.digest.clone())
            .collect()
    }

    fn rules(text: &str) -> RepositoryRules {
        text.parse().unwrap()
    }

    fn sorted(digests: Vec<Digest>) -> HashSet<Digest> {
        digests.into_iter().collect()
    }

    #[test]
    fn nothing_expires_without_a_retention_rule() {
        assert!(expired(GRACE, rules(""), vec![held(1, 400)]).is_empty());
    }

    #[test]
    fn expires_what_was_pushed_before_the_kept_days() {
        let held = vec![held(1, 40), held(2, 10)];
        assert_eq!(expired(GRACE, rules("keep-days=30"), held), [digest(1)]);
    }

    #[test]
    fn keeps_the_most_recently_pushed_and_expires_the_rest() {
        let held = vec![held(1, 3), held(2, 1), held(3, 2)];
        assert_eq!(expired(GRACE, rules("keep-last=2"), held), [digest(1)]);
    }

    #[test]
    fn keeps_what_either_rule_keeps() {
        let held = vec![held(1, 50), held(2, 20), held(3, 5)];
        assert_eq!(
            expired(GRACE, rules("keep-days=30;keep-last=1"), held),
            [digest(1)]
        );
    }

    #[test]
    fn counts_an_index_and_its_platforms_as_one_image() {
        let held = vec![held(1, 3), held(2, 2), held(3, 2), listing(4, 2, &[2, 3])];
        assert_eq!(expired(GRACE, rules("keep-last=1"), held), [digest(1)]);
    }

    #[test]
    fn counts_no_attachment_as_an_image() {
        let held = vec![held(1, 3), attached(2, 2, 1), held(3, 1), attached(4, 0, 3)];
        assert_eq!(
            sorted(expired(GRACE, rules("keep-last=2"), held)),
            HashSet::new()
        );
    }

    #[test]
    fn keeps_what_is_attached_to_a_kept_image() {
        let held = vec![held(1, 1), attached(2, 90, 1)];
        assert!(expired(GRACE, rules("keep-days=30"), held).is_empty());
    }

    #[test]
    fn expires_what_is_attached_to_an_image_that_expires() {
        let held = vec![held(1, 3), attached(2, 3, 1), held(3, 1)];
        assert_eq!(
            sorted(expired(GRACE, rules("keep-last=1"), held)),
            sorted(vec![digest(1), digest(2)])
        );
    }

    #[test]
    fn expires_what_an_index_that_expires_lists_alone() {
        let held = vec![held(1, 3), listing(2, 3, &[1]), held(3, 1)];
        assert_eq!(
            sorted(expired(GRACE, rules("keep-last=1"), held)),
            sorted(vec![digest(1), digest(2)])
        );
    }

    #[test]
    fn keeps_what_a_kept_index_of_indexes_lists_and_what_is_attached_to_it() {
        let held = vec![
            held(1, 90),
            listing(2, 90, &[1]),
            listing(3, 1, &[2]),
            attached(4, 90, 1),
            attached(5, 90, 4),
        ];
        assert!(expired(GRACE, rules("keep-days=30"), held).is_empty());
    }

    #[test]
    fn keeps_a_platform_a_kept_index_lists_though_an_expired_one_lists_it_too() {
        let held = vec![held(1, 9), listing(2, 9, &[1]), listing(3, 1, &[1])];
        assert_eq!(expired(GRACE, rules("keep-last=1"), held), [digest(2)]);
    }

    #[test]
    fn keeps_an_attachment_pushed_before_its_image_while_within_the_kept_days() {
        let held = vec![attached(1, 1, 9)];
        assert!(expired(GRACE, rules("keep-days=30;keep-last=1"), held).is_empty());
    }

    #[test]
    fn counts_an_attachment_pushed_before_its_image_as_no_image() {
        let held = vec![attached(1, 0, 9), held(2, 1)];
        assert!(expired(GRACE, rules("keep-last=1"), held).is_empty());
    }

    #[test]
    fn expires_an_attachment_whose_image_is_not_held_once_past_the_kept_days() {
        let held = vec![attached(1, 40, 9)];
        assert_eq!(expired(GRACE, rules("keep-days=30"), held), [digest(1)]);
    }

    #[test]
    fn keeps_an_image_while_the_platforms_of_one_being_pushed_wait_for_their_index() {
        let held = vec![held(1, 3), untagged(2, 0), untagged(3, 0)];
        assert!(expired(GRACE, rules("keep-last=2"), held).is_empty());
    }

    #[test]
    fn counts_an_untagged_manifest_nothing_lists_as_an_image_once_past_the_grace() {
        let held = vec![held(1, 3), untagged(2, 2), held(3, 1)];
        assert_eq!(
            sorted(expired(GRACE, rules("keep-last=1"), held)),
            sorted(vec![digest(1), digest(2)])
        );
    }

    #[test]
    fn keeps_a_tagged_image_over_the_platforms_of_a_push_that_never_finished() {
        let held = vec![held(1, 3), untagged(2, 2), untagged(3, 1)];
        assert_eq!(expired(GRACE, rules("keep-last=2"), held), [digest(2)]);
    }

    #[test]
    fn expires_an_index_before_what_it_lists() {
        let held = vec![held(1, 3), listing(2, 3, &[1]), held(3, 1)];
        assert_eq!(
            expired(GRACE, rules("keep-last=1"), held),
            [digest(2), digest(1)]
        );
    }

    #[test]
    fn expires_an_image_before_what_is_attached_to_it() {
        let held = vec![attached(1, 3, 2), attached(2, 3, 3), held(3, 3), held(4, 1)];
        assert_eq!(
            expired(GRACE, rules("keep-last=1"), held),
            [digest(3), digest(2), digest(1)]
        );
    }

    #[test]
    fn expires_two_manifests_each_attached_to_the_other() {
        let held = vec![attached(1, 40, 2), attached(2, 40, 1)];
        assert_eq!(
            sorted(expired(GRACE, rules("keep-days=30"), held)),
            sorted(vec![digest(1), digest(2)])
        );
    }
}
