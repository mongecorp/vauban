use vauban_identity_contract::Caller;

use super::port::{FoundRepository, NpmRepositories, NpmRepositoriesUnavailable, NpmRepository};

/// The most path segments a repository name addressed over npm has.
const DEEPEST_REPOSITORY: usize = 8;

/// What an npm request asks of the repository its path addresses.
#[derive(Debug, PartialEq, Eq)]
pub struct Addressed<'p> {
    pub repository: NpmRepository,
    pub request: &'p str,
}

/// The repository `path` addresses: the longest declared npm repository whose name the path
/// starts with, at most `DEEPEST_REPOSITORY` segments deep, whoever asks; none when the caller
/// may not read it, as when nobody declared it.
pub async fn addressed<'p>(
    repositories: &impl NpmRepositories,
    caller: &Caller,
    path: &'p str,
) -> Result<Option<Addressed<'p>>, NpmRepositoriesUnavailable> {
    let mut boundaries: Vec<usize> = path
        .match_indices('/')
        .map(|(at, _)| at)
        .take(DEEPEST_REPOSITORY)
        .collect();
    boundaries.reverse();
    for at in boundaries {
        match repositories.find(caller, &path[..at]).await? {
            Some(FoundRepository::Readable(repository)) => {
                return Ok(Some(Addressed {
                    repository,
                    request: &path[at + 1..],
                }));
            }
            Some(FoundRepository::Unreadable) => return Ok(None),
            None => {}
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Declared(&'static [&'static str]);

    impl NpmRepositories for Declared {
        async fn find(
            &self,
            _: &Caller,
            name: &str,
        ) -> Result<Option<FoundRepository>, NpmRepositoriesUnavailable> {
            Ok(self.0.contains(&name).then(|| {
                FoundRepository::Readable(NpmRepository {
                    name: name.to_owned(),
                })
            }))
        }

        async fn writable(&self, _: &Caller, _: &str) -> Result<bool, NpmRepositoriesUnavailable> {
            Ok(false)
        }
    }

    async fn addressed_among(
        declared: &'static [&'static str],
        path: &'static str,
    ) -> Option<(String, &'static str)> {
        addressed(&Declared(declared), &Caller::anonymous(), path)
            .await
            .expect("the repositories answer")
            .map(|addressed| (addressed.repository.name, addressed.request))
    }

    #[tokio::test]
    async fn a_ping_addresses_the_repository_before_it() {
        assert_eq!(
            addressed_among(&["team/js"], "team/js/-/ping").await,
            Some(("team/js".to_owned(), "-/ping"))
        );
    }

    #[tokio::test]
    async fn a_scoped_tarball_addresses_the_repository_before_its_scope() {
        assert_eq!(
            addressed_among(&["team/js"], "team/js/@scope/name/-/name-1.0.0.tgz").await,
            Some(("team/js".to_owned(), "@scope/name/-/name-1.0.0.tgz"))
        );
    }

    #[tokio::test]
    async fn the_longest_declared_repository_the_path_starts_with_is_addressed() {
        assert_eq!(
            addressed_among(&["team", "team/js"], "team/js/left-pad").await,
            Some(("team/js".to_owned(), "left-pad"))
        );
    }

    #[tokio::test]
    async fn a_path_that_starts_with_no_declared_repository_addresses_none() {
        assert_eq!(addressed_among(&["team/js"], "other/left-pad").await, None);
    }

    /// Declares nothing, and counts how often it is asked.
    #[derive(Default)]
    struct Counted(std::sync::atomic::AtomicUsize);

    impl NpmRepositories for Counted {
        async fn find(
            &self,
            _: &Caller,
            _: &str,
        ) -> Result<Option<FoundRepository>, NpmRepositoriesUnavailable> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(None)
        }

        async fn writable(&self, _: &Caller, _: &str) -> Result<bool, NpmRepositoriesUnavailable> {
            Ok(false)
        }
    }

    #[tokio::test]
    async fn asks_for_no_repository_deeper_than_a_repository_name_goes() {
        let repositories = Counted::default();
        let path = ["deep"; 40].join("/");

        addressed(&repositories, &Caller::anonymous(), &path)
            .await
            .expect("the repositories answer");

        assert_eq!(
            repositories.0.load(std::sync::atomic::Ordering::SeqCst),
            DEEPEST_REPOSITORY
        );
    }

    #[tokio::test]
    async fn a_repository_name_alone_asks_nothing_of_it() {
        assert_eq!(addressed_among(&["team/js"], "team/js").await, None);
    }
}
