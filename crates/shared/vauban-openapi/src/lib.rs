//! API documents folded into one, the only way they are combined: a schema name two documents
//! define differently is refused, where a plain merge would keep one silently.

use utoipa::openapi::{OpenApi, OpenApiBuilder};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("the schema `{0}` is defined twice, differently")]
pub struct SchemaClash(pub String);

/// The documents' paths and schemas in one document; a schema they define alike is kept once.
pub fn fold(documents: impl IntoIterator<Item = OpenApi>) -> Result<OpenApi, SchemaClash> {
    let mut documents = documents.into_iter();
    let mut folded = documents
        .next()
        .unwrap_or_else(|| OpenApiBuilder::new().build());
    for document in documents {
        refuse_clashes(&folded, &document)?;
        folded.merge(document);
    }
    Ok(folded)
}

fn refuse_clashes(folded: &OpenApi, document: &OpenApi) -> Result<(), SchemaClash> {
    let (Some(kept), Some(added)) = (&folded.components, &document.components) else {
        return Ok(());
    };
    match added.schemas.iter().find(|(name, schema)| {
        kept.schemas
            .get(*name)
            .is_some_and(|other| other != *schema)
    }) {
        Some((name, _)) => Err(SchemaClash(name.clone())),
        None => Ok(()),
    }
}
