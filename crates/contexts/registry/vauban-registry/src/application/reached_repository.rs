//! The repository a name reaches: one declared so, or one below a declared remote or virtual
//! repository.

use super::port::{Repositories, RepositoriesError};
use crate::domain::{Repository, RepositoryKind, RepositoryName};

/// The repository `name` reaches; none when it names none.
pub async fn reached(
    repositories: &impl Repositories,
    name: &RepositoryName,
) -> Result<Option<Repository>, RepositoriesError> {
    if let Some(declared) = repositories.find(name).await? {
        return Ok(Some(declared));
    }
    below_a_declared(repositories, name).await
}

/// An image below a declared remote, as the repository it becomes on its first pull, or below a
/// declared virtual repository, over the same path below each of its members.
async fn below_a_declared(
    repositories: &impl Repositories,
    name: &RepositoryName,
) -> Result<Option<Repository>, RepositoriesError> {
    let text = name.to_string();
    for (at, _) in text.rmatch_indices('/') {
        let ancestor: RepositoryName = text[..at]
            .parse()
            .expect("the leading components of a repository name name a repository");
        let Some(found) = repositories.find(&ancestor).await? else {
            continue;
        };
        let path = &text[at + 1..];
        return Ok(match found.kind() {
            RepositoryKind::Local => None,
            RepositoryKind::Remote => {
                let upstream = found
                    .upstream()
                    .expect("a remote repository has an upstream");
                Some(
                    Repository::remote(name.clone(), found.ecosystem(), upstream.below(path))
                        .below(&found),
                )
            }
            RepositoryKind::Virtual => {
                let members = found
                    .members()
                    .iter()
                    .map(|member| {
                        format!("{member}/{path}")
                            .parse()
                            .expect("a repository name and the path below another name one")
                    })
                    .collect();
                Some(
                    Repository::virtual_over(name.clone(), found.ecosystem(), members)
                        .below(&found),
                )
            }
        });
    }
    Ok(None)
}
