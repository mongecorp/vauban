use super::port::{Repositories, RepositoriesError};
use crate::domain::{DeclaredKind, RepositoryDeclaration, RepositoryName, Upstream};

/// The remote `name` is below once `declarations` have applied, by its line, and the upstream it
/// has for `name`. None when the nearest repository above answering to its own declaration is of
/// another kind, or left out of `declarations`.
pub async fn remote_above<'a>(
    repositories: &impl Repositories,
    declarations: &'a [RepositoryDeclaration],
    name: &RepositoryName,
) -> Result<Option<(&'a RepositoryDeclaration, Upstream)>, RepositoriesError> {
    let text = name.to_string();
    for (at, _) in text.rmatch_indices('/') {
        let above: RepositoryName = text[..at]
            .parse()
            .expect("the leading components of a repository name name a repository");
        if let Some(line) = declarations.iter().find(|line| line.name == above) {
            return Ok(match &line.kind {
                DeclaredKind::Remote(upstream) => Some((line, upstream.below(&text[at + 1..]))),
                DeclaredKind::Local | DeclaredKind::Virtual(_) => None,
            });
        }
        let kept = repositories.find(&above).await?;
        if kept.is_some_and(|kept| kept.declared_by().is_none()) {
            return Ok(None);
        }
    }
    Ok(None)
}
