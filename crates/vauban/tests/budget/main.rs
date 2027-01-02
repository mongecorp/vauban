mod advisory_sets;
mod affected;
#[allow(dead_code, reason = "shared with the specs, which use all of it")]
#[path = "../it/announced.rs"]
mod announced;
mod artefacts_list;
mod audit_record;
mod draft_preview;
mod findings_register;
mod images_by_artefact;
mod judged_after_push;
mod known_advisories;
mod matching;
mod npm_memory;
mod npm_remote;
mod outbox_backlog;
#[allow(dead_code, reason = "shared with the specs, which use all of it")]
#[path = "../it/own_database.rs"]
mod own_database;
mod page_judging;
mod percentile;
mod principal_groups;
mod pull_enforcement;
mod round_trips;
#[allow(dead_code, reason = "shared with the specs, which use all of it")]
#[path = "../it/served_registry.rs"]
mod served_registry;
#[path = "../it/shown_on_failure.rs"]
mod shown_on_failure;
#[path = "../it/unaccounted.rs"]
mod unaccounted;
mod waiver_register;
mod work_resilience;
