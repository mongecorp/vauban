//! `vauban maintain` rewrites the keys a trust kept before a declaration kept the public key
//! alone, so that what is kept is what is shown.

use std::sync::Mutex;

use uuid::Uuid;
use vauban_provenance::application::port::{KeptKeys, KeptTrustKeys, TrustPoliciesError};
use vauban_provenance::application::rewrite_kept_keys;

const KEY: &str = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEJ0zV17pJY5lcrJjyWiPoGSBezCXX\n9NKV7UKHQjmSIIZk5UiVQtfrNu7xwUzjchFJsdPIttTevj4Rl8mmtquRLg==\n-----END PUBLIC KEY-----\n";
const ANOTHER: &str = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAcbtMrd98KX/JTMRgmlHJOClJvVCAzZq+JnCNrqwRI88=\n-----END PUBLIC KEY-----\n";

/// Versions of trusts kept in memory, in the order they are read.
struct Kept(Mutex<Vec<KeptKeys>>);

impl Kept {
    fn holding(keys: &[&[&str]]) -> Self {
        let versions = keys
            .iter()
            .enumerate()
            .map(|(version, keys)| KeptKeys {
                repository: Uuid::from_u128(1),
                version: i64::try_from(version).expect("a few versions") + 1,
                keys: keys.iter().map(|key| (*key).to_owned()).collect(),
            })
            .collect();
        Self(Mutex::new(versions))
    }

    fn keys(&self) -> Vec<Vec<String>> {
        let versions = self.0.lock().expect("unpoisoned");
        versions.iter().map(|kept| kept.keys.clone()).collect()
    }
}

impl KeptTrustKeys for Kept {
    async fn kept_keys(
        &self,
        after: Option<&KeptKeys>,
        limit: usize,
    ) -> Result<Vec<KeptKeys>, TrustPoliciesError> {
        let versions = self.0.lock().expect("unpoisoned");
        Ok(versions
            .iter()
            .filter(|kept| after.is_none_or(|after| kept.version > after.version))
            .take(limit)
            .cloned()
            .collect())
    }

    async fn rewrite_keys(&self, rewritten: &KeptKeys) -> Result<(), TrustPoliciesError> {
        let mut versions = self.0.lock().expect("unpoisoned");
        for kept in versions.iter_mut() {
            if kept.version == rewritten.version {
                kept.keys.clone_from(&rewritten.keys);
            }
        }
        Ok(())
    }
}

#[tokio::test]
async fn keeps_a_key_kept_with_text_around_it_as_the_public_key_alone() {
    let surrounded = format!("the release key\n{KEY}{ANOTHER}");
    let kept = Kept::holding(&[&[&surrounded]]);

    rewrite_kept_keys(&kept, 10).await.expect("rewritten");

    assert_eq!(kept.keys(), vec![vec![KEY.to_owned()]]);
}

#[tokio::test]
async fn keeps_the_place_of_a_key_no_signature_can_be_verified_with_and_nothing_of_its_text() {
    let kept = Kept::holding(&[&[KEY, "kept before it was checked"]]);

    rewrite_kept_keys(&kept, 10).await.expect("rewritten");

    assert_eq!(kept.keys(), vec![vec![KEY.to_owned(), String::new()]]);
}

#[tokio::test]
async fn leaves_alone_a_version_rewritten_before() {
    let kept = Kept::holding(&[&[KEY, ""]]);

    let rewritten = rewrite_kept_keys(&kept, 10).await.expect("rewritten");

    assert_eq!(rewritten, 0);
}

#[tokio::test]
async fn answers_how_many_versions_it_rewrote_leaving_those_kept_as_declared() {
    let surrounded = format!("the release key\n{KEY}");
    let kept = Kept::holding(&[&[KEY], &[&surrounded], &[ANOTHER]]);

    let rewritten = rewrite_kept_keys(&kept, 10).await.expect("rewritten");

    assert_eq!(rewritten, 1);
}

#[tokio::test]
async fn rewrites_every_version_a_page_at_a_time() {
    let surrounded = format!("the release key\n{KEY}");
    let kept = Kept::holding(&[&[&surrounded], &[&surrounded], &[&surrounded]]);

    let rewritten = rewrite_kept_keys(&kept, 2).await.expect("rewritten");

    assert_eq!(rewritten, 3);
}
