//! Documents folded into one, refusing a schema name two of them define differently.

use serde::Serialize;
use utoipa::{OpenApi, ToSchema};
use vauban_openapi::{SchemaClash, fold};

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

    assert!(matches!(folded, Err(SchemaClash(name)) if name == "Standing"));
}

#[test]
fn folds_a_schema_two_documents_define_alike_into_one() {
    let folded = fold([waivers::Document::openapi(), denials::Sharing::openapi()])
        .expect("an identical schema is no clash");

    assert_eq!(schema_names(&folded), vec!["Problem", "Standing"]);
}
