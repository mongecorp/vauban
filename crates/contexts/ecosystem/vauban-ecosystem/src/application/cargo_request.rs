use vauban_identity_contract::Caller;

use super::port::{
    CargoRepositories, CargoRepositoriesUnavailable, CargoRepository, FoundCargoRepository,
};

/// The most path segments a repository name addressed over Cargo has.
const DEEPEST_REPOSITORY: usize = 8;

/// What a Cargo request asks of the repository its path addresses.
#[derive(Debug, PartialEq, Eq)]
pub struct AddressedCargo<'p> {
    pub repository: CargoRepository,
    pub request: &'p str,
}

/// The repository `path` addresses: the longest declared Cargo repository whose name the path
/// starts with, at most `DEEPEST_REPOSITORY` segments deep, whoever asks; none when the caller
/// may not read it, as when nobody declared it.
pub async fn addressed_cargo<'p>(
    repositories: &impl CargoRepositories,
    caller: &Caller,
    path: &'p str,
) -> Result<Option<AddressedCargo<'p>>, CargoRepositoriesUnavailable> {
    let mut boundaries: Vec<usize> = path
        .match_indices('/')
        .map(|(at, _)| at)
        .take(DEEPEST_REPOSITORY)
        .collect();
    boundaries.reverse();
    for at in boundaries {
        match repositories.find(caller, &path[..at]).await? {
            Some(FoundCargoRepository::Readable(repository)) => {
                return Ok(Some(AddressedCargo {
                    repository,
                    request: &path[at + 1..],
                }));
            }
            Some(FoundCargoRepository::Unreadable) => return Ok(None),
            None => {}
        }
    }
    Ok(None)
}
