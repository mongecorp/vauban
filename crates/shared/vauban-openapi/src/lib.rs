//! API documents folded into one, the only way they are combined: a schema name two documents
//! define differently, or an operation id declared twice, is refused, where a plain merge would
//! keep one silently.

use std::collections::BTreeSet;

use utoipa::openapi::path::Operation;
use utoipa::openapi::{OpenApi, OpenApiBuilder};

/// What two documents both claim, which one combined document cannot hold twice.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DocumentClash {
    #[error("the schema `{0}` is defined twice, differently")]
    Schema(String),
    #[error("the operation id `{0}` is declared twice")]
    Operation(String),
}

/// The documents' paths and schemas in one document; a schema they define alike is kept once.
pub fn fold(documents: impl IntoIterator<Item = OpenApi>) -> Result<OpenApi, DocumentClash> {
    let mut documents = documents.into_iter();
    let mut folded = documents
        .next()
        .unwrap_or_else(|| OpenApiBuilder::new().build());
    refuse_repeated_operations(&folded)?;
    for document in documents {
        refuse_schema_clashes(&folded, &document)?;
        refuse_repeated_operations(&document)?;
        refuse_operation_clashes(&folded, &document)?;
        folded.merge(document);
    }
    Ok(folded)
}

fn refuse_schema_clashes(folded: &OpenApi, document: &OpenApi) -> Result<(), DocumentClash> {
    let (Some(kept), Some(added)) = (&folded.components, &document.components) else {
        return Ok(());
    };
    match added.schemas.iter().find(|(name, schema)| {
        kept.schemas
            .get(*name)
            .is_some_and(|other| other != *schema)
    }) {
        Some((name, _)) => Err(DocumentClash::Schema(name.clone())),
        None => Ok(()),
    }
}

fn refuse_repeated_operations(document: &OpenApi) -> Result<(), DocumentClash> {
    let mut declared = BTreeSet::new();
    match operation_ids(document)
        .into_iter()
        .find(|id| !declared.insert(id.clone()))
    {
        Some(id) => Err(DocumentClash::Operation(id)),
        None => Ok(()),
    }
}

fn refuse_operation_clashes(folded: &OpenApi, document: &OpenApi) -> Result<(), DocumentClash> {
    let kept: BTreeSet<String> = operation_ids(folded).into_iter().collect();
    match operation_ids(document)
        .into_iter()
        .find(|id| kept.contains(id))
    {
        Some(id) => Err(DocumentClash::Operation(id)),
        None => Ok(()),
    }
}

fn operation_ids(document: &OpenApi) -> Vec<String> {
    document
        .paths
        .paths
        .values()
        .flat_map(|item| {
            [
                &item.get,
                &item.put,
                &item.post,
                &item.delete,
                &item.options,
                &item.head,
                &item.patch,
                &item.trace,
            ]
            .into_iter()
            .flatten()
            .chain(item.additional_operations.values())
            .filter_map(|operation: &Operation| operation.operation_id.clone())
            .collect::<Vec<_>>()
        })
        .collect()
}
