use vauban_identity_contract::Caller;

use super::port::{
    FoundMavenRepository, MavenRepositories, MavenRepositoriesUnavailable, MavenRepository,
};

/// The most path segments a repository name addressed over Maven has.
const DEEPEST_REPOSITORY: usize = 8;

/// What a Maven request asks of the repository its path addresses.
#[derive(Debug, PartialEq, Eq)]
pub struct AddressedMaven<'p> {
    pub repository: MavenRepository,
    pub request: &'p str,
}

/// The repository `path` addresses: the longest declared Maven repository whose name the path
/// starts with, at most `DEEPEST_REPOSITORY` segments deep, whoever asks; none when the caller
/// may not read it, as when nobody declared it.
pub async fn addressed_maven<'p>(
    repositories: &impl MavenRepositories,
    caller: &Caller,
    path: &'p str,
) -> Result<Option<AddressedMaven<'p>>, MavenRepositoriesUnavailable> {
    let mut boundaries: Vec<usize> = path
        .match_indices('/')
        .map(|(at, _)| at)
        .take(DEEPEST_REPOSITORY)
        .collect();
    boundaries.reverse();
    for at in boundaries {
        match repositories.find(caller, &path[..at]).await? {
            Some(FoundMavenRepository::Readable(repository)) => {
                return Ok(Some(AddressedMaven {
                    repository,
                    request: &path[at + 1..],
                }));
            }
            Some(FoundMavenRepository::Unreadable) => return Ok(None),
            None => {}
        }
    }
    Ok(None)
}
