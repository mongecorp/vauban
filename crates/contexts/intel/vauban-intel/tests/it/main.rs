mod advisory_feeds_api;
mod advisory_resolution;
mod advisory_sets;
mod advisory_summary;
mod affected_api;
mod affected_artefacts;
mod affected_by;
mod artefact_findings_api;
mod artefact_matching;
mod components_extracted;
mod feed_age;
mod findings_published;
mod findings_rebuild;
mod findings_register;
mod findings_register_api;
mod findings_register_store;
mod findings_store;
mod matched_facts;
mod matching;
mod mirror_import;
mod ordering_properties;
mod osv_download;
mod osv_normalisation;
mod package_naming;
mod rematching;
mod version_ordering;

/// The advisory set is one for the whole install, so every test that opens one takes its turn.
static THE_ADVISORY_SET: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
