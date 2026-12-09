//! Documents folded into one, refusing a schema name two of them define differently.

use serde::Serialize;
use utoipa::{OpenApi, ToSchema};
use vauban_openapi::{DocumentClash, fold};

mod waivers {
    use super::*;

    /// Where a waiver stands.
    #[derive(Serialize, ToSchema)]
    pub struct Standing {
        pub expires_at: String,
    }

    #[derive(Serialize, ToSchema)]
    pub struct Problem {
        pub detail: String,
    }

    #[derive(OpenApi)]
    #[openapi(components(schemas(Standing, Problem)))]
    pub struct Document;
}

mod denials {
    use super::*;

    /// Whether a refusal stands: the same name as a waiver's, a different shape.
    #[derive(Serialize, ToSchema)]
    pub struct Standing {
        pub state: String,
    }

    #[derive(Serialize, ToSchema)]
    pub struct Problem {
        pub detail: String,
    }

    #[derive(OpenApi)]
    #[openapi(components(schemas(Problem)))]
    pub struct Sharing;

    #[derive(OpenApi)]
    #[openapi(components(schemas(Standing, Problem)))]
    pub struct Clashing;
}

fn schema_names(document: &utoipa::openapi::OpenApi) -> Vec<String> {
    document
        .components
        .as_ref()
        .map(|components| components.schemas.keys().cloned().collect())
        .unwrap_or_default()
}

#[test]
fn refuses_a_schema_name_two_documents_define_differently() {
    let folded = fold([waivers::Document::openapi(), denials::Clashing::openapi()]);

    assert!(matches!(folded, Err(DocumentClash::Schema(name)) if name == "Standing"));
}

#[test]
fn folds_a_schema_two_documents_define_alike_into_one() {
    let folded = fold([waivers::Document::openapi(), denials::Sharing::openapi()])
        .expect("an identical schema is no clash");

    assert_eq!(schema_names(&folded), vec!["Problem", "Standing"]);
}

mod tokens {
    use super::*;

    #[utoipa::path(get, path = "/api/tokens/{id}", operation_id = "read")]
    #[allow(dead_code)]
    pub fn read() {}

    #[derive(OpenApi)]
    #[openapi(paths(read))]
    pub struct Document;
}

mod denials_read {
    use super::*;

    #[utoipa::path(get, path = "/api/denials/{reference}", operation_id = "read")]
    #[allow(dead_code)]
    pub fn read() {}

    #[utoipa::path(get, path = "/api/denials", operation_id = "list_denials")]
    #[allow(dead_code)]
    pub fn list() {}

    #[derive(OpenApi)]
    #[openapi(paths(read))]
    pub struct Clashing;

    #[derive(OpenApi)]
    #[openapi(paths(list))]
    pub struct Distinct;
}

#[test]
fn refuses_an_operation_id_two_documents_both_declare() {
    let folded = fold([
        tokens::Document::openapi(),
        denials_read::Clashing::openapi(),
    ]);

    assert!(matches!(folded, Err(DocumentClash::Operation(id)) if id == "read"));
}

#[test]
fn folds_operations_whose_ids_differ() {
    let folded = fold([
        tokens::Document::openapi(),
        denials_read::Distinct::openapi(),
    ])
    .expect("distinct operation ids are no clash");

    assert_eq!(folded.paths.paths.len(), 2);
}

mod tokens_and_denials {
    use super::*;

    #[derive(OpenApi)]
    #[openapi(paths(tokens::read, denials_read::read))]
    pub struct Document;
}

#[test]
fn refuses_an_operation_id_one_document_declares_twice() {
    let folded = fold([tokens_and_denials::Document::openapi()]);

    assert!(matches!(folded, Err(DocumentClash::Operation(id)) if id == "read"));
}
