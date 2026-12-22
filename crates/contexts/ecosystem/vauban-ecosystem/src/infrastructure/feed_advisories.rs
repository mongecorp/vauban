//! What `npm audit` is answered from: the advisories the feeds file against npm packages.

use std::collections::HashMap;

use vauban_intel_contract::{
    AskedPackage, PackageAdvisories, PackageAdvisoriesUnavailable, PackageAdvisory,
};

use crate::application::port::NpmAdvisories;

/// The ecosystem as the feeds name it.
const NPM: &str = "npm";

pub struct FeedAdvisories<A> {
    advisories: A,
}

impl<A> FeedAdvisories<A> {
    pub fn new(advisories: A) -> Self {
        Self { advisories }
    }
}

impl<A: PackageAdvisories> NpmAdvisories for FeedAdvisories<A> {
    async fn affecting(
        &self,
        asked: &[AskedPackage],
    ) -> Result<HashMap<String, Vec<PackageAdvisory>>, PackageAdvisoriesUnavailable> {
        self.advisories.affecting(NPM, asked).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    /// Remembers the ecosystem each audit is asked in.
    #[derive(Default)]
    struct Asked(Mutex<Vec<String>>);

    impl PackageAdvisories for Asked {
        async fn affecting(
            &self,
            ecosystem: &str,
            _: &[AskedPackage],
        ) -> Result<HashMap<String, Vec<PackageAdvisory>>, PackageAdvisoriesUnavailable> {
            self.0.lock().expect("the asked").push(ecosystem.to_owned());
            Ok(HashMap::new())
        }
    }

    #[tokio::test]
    async fn asks_for_the_advisories_feeds_file_under_npm() {
        let advisories = FeedAdvisories::new(Asked::default());

        advisories
            .affecting(&[])
            .await
            .expect("the advisories answer");

        assert_eq!(
            *advisories.advisories.0.lock().unwrap(),
            vec!["npm".to_owned()]
        );
    }
}
