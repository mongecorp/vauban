//! `vauban dump-openapi`: the document `contract/` is generated from.

use vauban_composition::infrastructure::http as composition_http;
use vauban_identity::infrastructure::http as session;
use vauban_intel::infrastructure::http as intel_http;
use vauban_policy::infrastructure::http as policy_http;
use vauban_provenance::infrastructure::http as provenance_http;
use vauban_registry::infrastructure::http as oci;
use vauban_registry::infrastructure::http::repositories_openapi;
use vauban_storage::infrastructure::http as storage_http;

pub fn dump_openapi() -> Result<(), Box<dyn std::error::Error>> {
    println!(
        "{}",
        vauban_api::openapi(contexts_openapi()).to_pretty_json()?
    );
    Ok(())
}

/// What the contexts answer under `/api`, as their documents describe it.
pub fn contexts_openapi() -> utoipa::openapi::OpenApi {
    vauban_openapi::fold([
        session::openapi(),
        composition_http::openapi(),
        policy_http::openapi(),
        provenance_http::openapi(),
        intel_http::openapi(),
        storage_http::openapi(),
        oci::openapi(),
        repositories_openapi(),
        oci::repository_enforcement_openapi(),
        oci::artefacts_openapi(),
        oci::promotion_preview_openapi(),
    ])
    .expect("no two contexts define a schema differently or declare the same operation id")
}
