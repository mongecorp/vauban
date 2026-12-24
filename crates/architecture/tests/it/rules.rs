use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use quote::ToTokens;
use syn::UseTree;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use walkdir::WalkDir;

const INFRASTRUCTURE_ONLY: [&str; 10] = [
    "sqlx",
    "axum",
    "scalar_api_reference",
    "reqwest",
    "hyper",
    "tower",
    "tower_http",
    "utoipa",
    "utoipa_axum",
    "aws_sdk_s3",
];

const IO_ONLY: [&str; 4] = ["std::fs", "std::net", "std::process", "std::env"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bucket {
    Context,
    Shared,
    Adapter,
    Binary,
    Architecture,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layer {
    Contract,
    Domain,
    Application,
    Infrastructure,
    Root,
}

struct SourceFile {
    path: PathBuf,
    krate: String,
    bucket: Bucket,
    layer: Layer,
    /// Whether it lies under its crate's `tests/`, compiled into no binary.
    is_a_test: bool,
    references: Vec<(usize, String)>,
    /// The lines that match on an `Action` or compare one.
    action_inspections: Vec<usize>,
    /// The lines where a sqlx query macro holds an outer join.
    outer_joins: Vec<usize>,
    /// The lines that merge one API document into another.
    document_merges: Vec<usize>,
    /// The tables a query names after FROM, JOIN, INTO or UPDATE, by line.
    tables: Vec<(usize, String)>,
    /// The lines that compile in a file from under a `tests/` directory.
    test_inclusions: Vec<usize>,
    /// The numbers it names PostgreSQL advisory locks by, by line.
    advisory_locks: Vec<(usize, i64)>,
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("workspace root")
        .to_path_buf()
}

fn bucket_of(relative: &Path) -> Bucket {
    let parts: Vec<_> = relative.components().map(|c| c.as_os_str()).collect();
    match parts.get(1).and_then(|p| p.to_str()) {
        Some("contexts") => Bucket::Context,
        Some("shared") => Bucket::Shared,
        Some("adapters") => Bucket::Adapter,
        Some("architecture") => Bucket::Architecture,
        _ => Bucket::Binary,
    }
}

fn crate_dir_of(file: &Path) -> PathBuf {
    let mut dir = file.parent().expect("parent").to_path_buf();
    while !dir.join("Cargo.toml").exists() {
        dir = dir
            .parent()
            .expect("crate root above a source file")
            .to_path_buf();
    }
    dir
}

fn layer_of(file: &Path, crate_dir: &Path, krate: &str) -> Layer {
    if krate.ends_with("_contract") {
        return Layer::Contract;
    }
    let inside = file.strip_prefix(crate_dir.join("src")).unwrap_or(file);
    match inside
        .components()
        .next()
        .and_then(|c| c.as_os_str().to_str())
    {
        Some("contract") => Layer::Contract,
        Some("domain") => Layer::Domain,
        Some("application") => Layer::Application,
        Some("infrastructure") => Layer::Infrastructure,
        _ => Layer::Root,
    }
}

fn flatten(tree: &UseTree, prefix: &mut Vec<String>, out: &mut Vec<String>) {
    match tree {
        UseTree::Path(path) => {
            prefix.push(path.ident.to_string());
            flatten(&path.tree, prefix, out);
            prefix.pop();
        }
        UseTree::Group(group) => {
            for item in &group.items {
                flatten(item, prefix, out);
            }
        }
        UseTree::Name(name) => {
            let mut full = prefix.clone();
            full.push(name.ident.to_string());
            out.push(full.join("::"));
        }
        UseTree::Rename(rename) => {
            let mut full = prefix.clone();
            full.push(rename.ident.to_string());
            out.push(full.join("::"));
        }
        UseTree::Glob(_) => out.push(prefix.join("::")),
    }
}

/// Every path the file names, with its line: imports and inline paths alike, each under its own
/// name whatever name the file imported it under.
fn references(parsed: &syn::File) -> Vec<(usize, String)> {
    let mut collector = References::default();
    collector.visit_file(parsed);
    let References { found, renamed } = collector;
    found
        .into_iter()
        .map(|(line, path)| (line, under_its_own_name(path, &renamed)))
        .collect()
}

fn under_its_own_name(path: String, renamed: &HashMap<String, String>) -> String {
    let (head, rest) = path.split_once("::").unwrap_or((&path, ""));
    match renamed.get(head) {
        Some(own) if rest.is_empty() => own.clone(),
        Some(own) => format!("{own}::{rest}"),
        None => path,
    }
}

/// The names `tree` imports under another, each with the path it stands for.
fn renames(tree: &UseTree, prefix: &str, out: &mut HashMap<String, String>) {
    match tree {
        UseTree::Path(path) => renames(&path.tree, &format!("{prefix}{}::", path.ident), out),
        UseTree::Group(group) => {
            for item in &group.items {
                renames(item, prefix, out);
            }
        }
        UseTree::Rename(rename) => {
            let own = format!("{prefix}{}", rename.ident);
            let own = own.strip_suffix("::self").unwrap_or(&own).to_owned();
            out.insert(rename.rename.to_string(), own);
        }
        UseTree::Name(_) | UseTree::Glob(_) => {}
    }
}

#[derive(Default)]
struct References {
    found: Vec<(usize, String)>,
    renamed: HashMap<String, String>,
}

impl<'ast> Visit<'ast> for References {
    fn visit_item_use(&mut self, item_use: &'ast syn::ItemUse) {
        let line = item_use.use_token.span.start().line;
        let mut collected = Vec::new();
        flatten(&item_use.tree, &mut Vec::new(), &mut collected);
        renames(&item_use.tree, "", &mut self.renamed);
        self.found
            .extend(collected.into_iter().map(|path| (line, path)));
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        if let Some(first) = path.segments.first() {
            let segments: Vec<_> = path.segments.iter().map(|s| s.ident.to_string()).collect();
            self.found
                .push((first.ident.span().start().line, segments.join("::")));
        }
        visit::visit_path(self, path);
    }
}

fn sources() -> Vec<SourceFile> {
    let root = workspace_root();
    let mut files = Vec::new();

    for entry in WalkDir::new(root.join("crates"))
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .filter(|e| e.path().extension().is_some_and(|x| x == "rs"))
    {
        let path = entry.path().to_path_buf();
        let crate_dir = crate_dir_of(&path);
        let krate = crate_dir
            .file_name()
            .and_then(|n| n.to_str())
            .expect("crate directory name")
            .replace('-', "_");
        let relative = path.strip_prefix(&root).unwrap_or(&path).to_path_buf();

        let text = std::fs::read_to_string(&path).expect("readable source");
        let parsed = syn::parse_file(&text).expect("parsable source");

        let references = references(&parsed);
        let action_inspections = action_inspections(&parsed);
        let outer_joins = outer_joins(&parsed);
        let document_merges = document_merges(&parsed);
        let tables = tables_named(&text);
        let test_inclusions = test_inclusions(&text);
        let advisory_locks = advisory_locks(&text, &parsed);

        files.push(SourceFile {
            layer: layer_of(&path, &crate_dir, &krate),
            bucket: bucket_of(&relative),
            is_a_test: path.starts_with(crate_dir.join("tests")),
            path: relative,
            krate,
            references,
            action_inspections,
            outer_joins,
            document_merges,
            tables,
            test_inclusions,
            advisory_locks,
        });
    }

    files
}

/// The tables `text` names after FROM, JOIN, INTO or UPDATE, as SQL is written here: in capitals.
fn tables_named(text: &str) -> Vec<(usize, String)> {
    let mut named = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let words: Vec<&str> = line
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .filter(|word| !word.is_empty())
            .collect();
        for pair in words.windows(2) {
            if ["FROM", "JOIN", "INTO", "UPDATE"].contains(&pair[0]) {
                named.push((index + 1, pair[1].to_owned()));
            }
        }
    }
    named
}

/// The tables a context keeps to itself, by the crate that owns them: another reads them through
/// that context's contract, or a view it publishes there.
const OWNED_TABLES: [(&str, &[&str]); 1] = [(
    "vauban_composition",
    &["component", "artefact_component", "artefact_composition"],
)];

fn context_crates(files: &[SourceFile]) -> BTreeSet<String> {
    files
        .iter()
        .filter(|f| f.bucket == Bucket::Context && !f.krate.ends_with("_contract"))
        .map(|f| f.krate.clone())
        .collect()
}

fn report(violations: Vec<String>) {
    assert!(
        violations.is_empty(),
        "architecture rules violated:\n  {}\n",
        violations.join("\n  ")
    );
}

#[test]
fn the_domain_stays_pure() {
    let files = sources();
    let mut violations = Vec::new();

    for file in files.iter().filter(|f| {
        matches!(
            f.layer,
            Layer::Contract | Layer::Domain | Layer::Application
        )
    }) {
        for (line, path) in &file.references {
            let head = path.split("::").next().unwrap_or_default();
            if INFRASTRUCTURE_ONLY.contains(&head) {
                violations.push(format!(
                    "{}:{} {:?} imports `{}` — adapters belong to infrastructure",
                    file.path.display(),
                    line,
                    file.layer,
                    path
                ));
            }
            if IO_ONLY.iter().any(|io| path.starts_with(io)) {
                violations.push(format!(
                    "{}:{} {:?} performs I/O via `{}`",
                    file.path.display(),
                    line,
                    file.layer,
                    path
                ));
            }
        }
    }

    report(violations);
}

#[test]
fn the_domain_depends_on_ports_only() {
    let files = sources();
    let mut violations = Vec::new();

    for file in files.iter().filter(|f| f.layer == Layer::Domain) {
        for (line, path) in &file.references {
            let segments: Vec<_> = path.split("::").collect();
            if segments.contains(&"infrastructure") {
                violations.push(format!(
                    "{}:{} domain imports infrastructure via `{}`",
                    file.path.display(),
                    line,
                    path
                ));
            }
            if segments.contains(&"application") && !segments.contains(&"port") {
                violations.push(format!(
                    "{}:{} domain imports `{}` — only `application::port` is visible from the domain",
                    file.path.display(),
                    line,
                    path
                ));
            }
        }
    }

    report(violations);
}

#[test]
fn the_application_never_reaches_into_infrastructure() {
    let files = sources();
    let mut violations = Vec::new();

    for file in files.iter().filter(|f| f.layer == Layer::Application) {
        for (line, path) in &file.references {
            if path.split("::").any(|s| s == "infrastructure") {
                violations.push(format!(
                    "{}:{} application imports infrastructure via `{}`",
                    file.path.display(),
                    line,
                    path
                ));
            }
        }
    }

    report(violations);
}

#[test]
fn a_contract_carries_no_implementation() {
    let files = sources();
    let mut violations = Vec::new();

    for file in files.iter().filter(|f| f.layer == Layer::Contract) {
        for (line, path) in &file.references {
            if path
                .split("::")
                .any(|s| matches!(s, "domain" | "application" | "infrastructure"))
            {
                violations.push(format!(
                    "{}:{} contract imports `{}` — a contract is data and traits",
                    file.path.display(),
                    line,
                    path
                ));
            }
        }
    }

    report(violations);
}

#[test]
fn contexts_integrate_through_published_contracts() {
    let files = sources();
    let contexts = context_crates(&files);
    let mut violations = Vec::new();

    for file in files
        .iter()
        .filter(|f| !matches!(f.bucket, Bucket::Binary | Bucket::Architecture))
    {
        for (line, path) in &file.references {
            let segments: Vec<_> = path.split("::").collect();
            let head = segments.first().copied().unwrap_or_default();

            if !contexts.contains(head) || head == file.krate {
                continue;
            }
            if segments.get(1).copied() == Some("contract") {
                continue;
            }

            violations.push(format!(
                "{}:{} `{}` reaches past `{}::contract` — cross-context access goes through the published contract",
                file.path.display(),
                line,
                path,
                head
            ));
        }
    }

    report(violations);
}

/// The crates that answer *may they?*: the identity context standalone, the federation adapter
/// federated, and the contract that defines the answer.
const DECIDERS: [&str; 3] = [
    "vauban_identity",
    "vauban_identity_contract",
    "vauban_federation",
];

/// A test may make one, to stand in for the adapter.
#[test]
fn only_an_authorisation_adapter_makes_a_decision() {
    let files = sources();
    let mut violations = Vec::new();

    for file in files
        .iter()
        .filter(|f| !f.is_a_test && !DECIDERS.contains(&f.krate.as_str()))
    {
        for (line, path) in &file.references {
            if path.ends_with("Decision::permitted") || path.ends_with("Decision::denied") {
                violations.push(format!(
                    "{}:{} `{}` makes a decision — ask the authorisation port for one",
                    file.path.display(),
                    line,
                    path
                ));
            }
        }
    }

    report(violations);
}

#[test]
fn every_context_declares_the_four_layers() {
    let root = workspace_root();
    let mut violations = Vec::new();

    for entry in WalkDir::new(root.join("crates/contexts"))
        .min_depth(2)
        .max_depth(2)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_dir())
    {
        let krate = entry.file_name().to_string_lossy().to_string();
        if krate.ends_with("-contract") {
            continue;
        }
        for layer in ["contract", "domain", "application", "infrastructure"] {
            let module = entry.path().join("src").join(layer);
            if !module.is_dir() {
                violations.push(format!("{krate} has no `{layer}` layer"));
            }
        }
    }

    report(violations);
}

/// Where a file asks what an `Action` is: a pattern naming one, an `==` or `!=` with one, or a
/// `matches!` over one.
fn action_inspections(parsed: &syn::File) -> Vec<usize> {
    let mut inspections = ActionInspections::default();
    inspections.visit_file(parsed);
    inspections.lines
}

#[derive(Default)]
struct ActionInspections {
    lines: Vec<usize>,
}

fn names_an_action(tokens: &proc_macro2::TokenStream) -> bool {
    tokens.to_string().contains("Action ::")
}

impl<'ast> Visit<'ast> for ActionInspections {
    fn visit_pat(&mut self, pat: &'ast syn::Pat) {
        let tokens = pat.to_token_stream();
        if names_an_action(&tokens) {
            self.lines.push(pat.span().start().line);
        }
        visit::visit_pat(self, pat);
    }

    fn visit_expr_binary(&mut self, binary: &'ast syn::ExprBinary) {
        let is_comparison = matches!(binary.op, syn::BinOp::Eq(_) | syn::BinOp::Ne(_));
        if is_comparison && names_an_action(&binary.to_token_stream()) {
            self.lines.push(binary.span().start().line);
        }
        visit::visit_expr_binary(self, binary);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if mac.path.is_ident("matches") && names_an_action(&mac.tokens) {
            self.lines.push(mac.path.span().start().line);
        }
        visit::visit_macro(self, mac);
    }
}

#[test]
fn only_the_deciders_ask_what_an_action_is() {
    let files = sources();
    let mut violations = Vec::new();

    for file in files
        .iter()
        .filter(|f| !DECIDERS.contains(&f.krate.as_str()))
    {
        for line in &file.action_inspections {
            violations.push(format!(
                "{}:{} decides on an `Action` — permission is the authorisation port's to decide",
                file.path.display(),
                line
            ));
        }
    }

    report(violations);
}

fn inspected(source: &str) -> Vec<usize> {
    action_inspections(&syn::parse_file(source).expect("parsable source"))
}

#[test]
fn a_match_on_an_action_is_an_inspection() {
    assert_eq!(
        inspected("fn f(a: Action) -> bool {\n match a { Action::Promote => true, _ => false } }"),
        [2]
    );
}

#[test]
fn comparing_an_action_is_an_inspection() {
    assert_eq!(
        inspected("fn f(a: Action) -> bool {\n a == Action::Promote }"),
        [2]
    );
}

#[test]
fn matches_over_an_action_is_an_inspection() {
    assert_eq!(
        inspected("fn f(a: Action) -> bool {\n matches!(a, Action::Write | Action::Promote) }"),
        [2]
    );
}

#[test]
fn naming_the_action_asked_about_is_no_inspection() {
    assert!(
        inspected("async fn f(z: Z) { z.check(actor, Action::Read, resource).await; }").is_empty()
    );
}

/// Where a sqlx query macro holds a LEFT, RIGHT or FULL join.
fn outer_joins(parsed: &syn::File) -> Vec<usize> {
    let mut joins = OuterJoins::default();
    joins.visit_file(parsed);
    joins.lines
}

#[derive(Default)]
struct OuterJoins {
    lines: Vec<usize>,
}

fn is_sqlx_query(mac: &syn::Macro) -> bool {
    mac.path
        .segments
        .last()
        .is_some_and(|segment| segment.ident.to_string().starts_with("query"))
}

fn holds_an_outer_join(sql: &str) -> bool {
    let words: Vec<String> = sql
        .split(|c: char| !c.is_ascii_alphabetic())
        .filter(|word| !word.is_empty())
        .map(str::to_ascii_uppercase)
        .collect();
    words.windows(2).enumerate().any(|(at, pair)| {
        let is_outer = matches!(pair[0].as_str(), "LEFT" | "RIGHT" | "FULL");
        let joins = pair[1] == "JOIN"
            || (pair[1] == "OUTER" && words.get(at + 2).is_some_and(|word| word == "JOIN"));
        is_outer && joins
    })
}

impl<'ast> Visit<'ast> for OuterJoins {
    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if is_sqlx_query(mac) && holds_an_outer_join(&mac.tokens.to_string()) {
            self.lines.push(mac.path.span().start().line);
        }
        visit::visit_macro(self, mac);
    }
}

#[test]
fn no_sqlx_query_outer_joins() {
    let files = sources();
    let mut violations = Vec::new();

    for file in &files {
        for line in &file.outer_joins {
            violations.push(format!(
                "{}:{} joins outward in a sqlx query — use inner joins, and a second query for the optional rows",
                file.path.display(),
                line
            ));
        }
    }

    report(violations);
}

fn joined_outward(source: &str) -> Vec<usize> {
    outer_joins(&syn::parse_file(source).expect("parsable source"))
}

#[test]
fn a_left_join_in_a_query_macro_is_an_outer_join() {
    assert_eq!(
        joined_outward("fn f() {\n sqlx::query!(\"SELECT 1 FROM a LEFT JOIN b ON true\"); }"),
        [2]
    );
}

#[test]
fn a_full_outer_join_in_a_raw_query_string_is_an_outer_join() {
    assert_eq!(
        joined_outward(
            "fn f() {\n sqlx::query_as!(Row, r#\"SELECT 1 FROM a\n FULL OUTER JOIN b ON true\"#); }"
        ),
        [2]
    );
}

#[test]
fn an_inner_join_is_no_outer_join() {
    assert!(
        joined_outward("fn f() { sqlx::query!(\"SELECT 1 FROM a JOIN b ON true\"); }").is_empty()
    );
}

fn referenced_paths(source: &str) -> Vec<String> {
    let parsed = syn::parse_file(source).expect("parsable source");
    references(&parsed)
        .into_iter()
        .map(|(_, path)| path)
        .collect()
}

#[test]
fn an_inline_path_counts_as_a_reference() {
    let paths = referenced_paths("fn load() { let _ = std::fs::read(\"blob\"); }");
    assert!(paths.contains(&"std::fs::read".to_owned()), "{paths:?}");
}

#[test]
fn a_macro_counts_as_a_reference() {
    let paths = referenced_paths("fn load() { sqlx::query!(\"SELECT 1\"); }");
    assert!(paths.contains(&"sqlx::query".to_owned()), "{paths:?}");
}

#[test]
fn an_import_inside_a_function_counts_as_a_reference() {
    let paths = referenced_paths("fn load() { use std::net::TcpStream; }");
    assert!(
        paths.contains(&"std::net::TcpStream".to_owned()),
        "{paths:?}"
    );
}

#[test]
fn a_type_imported_under_another_name_counts_under_its_own() {
    let paths =
        referenced_paths("use identity::Decision as Answer; fn allow() { Answer::permitted(); }");
    assert!(
        paths.contains(&"identity::Decision::permitted".to_owned()),
        "{paths:?}"
    );
}

#[test]
fn a_module_imported_under_another_name_counts_under_its_own() {
    let paths = referenced_paths(
        "use identity::answers::{self as given}; fn allow() { given::Decision::permitted(); }",
    );
    assert!(
        paths.contains(&"identity::answers::Decision::permitted".to_owned()),
        "{paths:?}"
    );
}

fn requires_an_extension(migration: &str) -> bool {
    migration.to_ascii_uppercase().contains("CREATE EXTENSION")
}

/// An operator's PostgreSQL needs no extension.
#[test]
fn no_migration_requires_a_postgresql_extension() {
    let migrations = workspace_root().join("migrations");
    let violations = std::fs::read_dir(&migrations)
        .expect("the migrations directory")
        .map(|entry| entry.expect("a readable migration").path())
        .filter(|path| {
            requires_an_extension(&std::fs::read_to_string(path).expect("a readable migration"))
        })
        .map(|path| format!("{} creates an extension", path.display()))
        .collect();
    report(violations);
}

#[test]
fn an_extension_counts_in_any_case() {
    assert!(requires_an_extension(
        "create extension if not exists pg_trgm;"
    ));
}

/// The lines of `#[instrument]` attributes that do not `skip_all`: each would record every
/// argument, a password or a token among them, as a span field.
fn instrumentation_recording_arguments(parsed: &syn::File) -> Vec<usize> {
    let mut found = InstrumentationRecordingArguments::default();
    found.visit_file(parsed);
    found.lines
}

#[derive(Default)]
struct InstrumentationRecordingArguments {
    lines: Vec<usize>,
}

impl<'ast> Visit<'ast> for InstrumentationRecordingArguments {
    fn visit_attribute(&mut self, attribute: &'ast syn::Attribute) {
        let is_instrument = attribute
            .path()
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "instrument");
        if is_instrument && !attribute.to_token_stream().to_string().contains("skip_all") {
            self.lines.push(attribute.span().start().line);
        }
        visit::visit_attribute(self, attribute);
    }
}

/// #112: no principal or credential reaches a span field by being an argument.
#[test]
fn no_instrumented_function_records_its_arguments() {
    let root = workspace_root();
    let violations = WalkDir::new(root.join("crates"))
        .into_iter()
        .filter_map(Result::ok)
        .filter(|entry| entry.path().extension().is_some_and(|x| x == "rs"))
        .flat_map(|entry| {
            let text = std::fs::read_to_string(entry.path()).expect("readable source");
            let parsed = syn::parse_file(&text).expect("parsable source");
            instrumentation_recording_arguments(&parsed)
                .into_iter()
                .map(move |line| {
                    format!(
                        "{}:{line} instruments without skip_all",
                        entry.path().display()
                    )
                })
        })
        .collect();
    report(violations);
}

#[test]
fn an_instrument_without_skip_all_records_arguments() {
    let parsed = syn::parse_file("#[tracing::instrument] fn sign_in(password: &str) {}")
        .expect("parsable source");
    assert_eq!(instrumentation_recording_arguments(&parsed), [1]);
}

#[test]
fn an_instrument_with_skip_all_records_none() {
    let parsed = syn::parse_file("#[instrument(skip_all, fields(route))] fn serve() {}")
        .expect("parsable source");
    assert!(instrumentation_recording_arguments(&parsed).is_empty());
}

/// Each `.rs` file directly under a crate's `tests/` links a test binary of its own.
fn integration_tests_outside_one_binary(root: &Path) -> Vec<String> {
    WalkDir::new(root.join("crates"))
        .into_iter()
        .flatten()
        .filter(|entry| entry.file_type().is_file())
        .filter(|entry| {
            entry
                .path()
                .extension()
                .is_some_and(|extension| extension == "rs")
        })
        .filter(|entry| {
            entry
                .path()
                .parent()
                .is_some_and(|directory| directory.ends_with("tests"))
        })
        .map(|entry| {
            format!(
                "{}: an integration test lives under tests/it/, a latency budget under tests/budget/",
                entry
                    .path()
                    .strip_prefix(root)
                    .unwrap_or(entry.path())
                    .display()
            )
        })
        .collect()
}

/// Each crate whose `tests/budget/` holds latency budgets that `cargo test` would run with everything else.
fn latency_budgets_in_the_default_run(root: &Path) -> Vec<String> {
    WalkDir::new(root.join("crates"))
        .into_iter()
        .flatten()
        .filter(|entry| entry.file_type().is_dir() && entry.path().ends_with("tests/budget"))
        .filter_map(|entry| entry.path().parent()?.parent().map(Path::to_path_buf))
        .filter(|krate| !declares_budget_apart(krate))
        .map(|krate| {
            format!(
                "{}: declare [[test]] name = \"budget\" with test = false, so `just budget` alone runs it",
                krate.strip_prefix(root).unwrap_or(&krate).join("Cargo.toml").display()
            )
        })
        .collect()
}

fn declares_budget_apart(krate: &Path) -> bool {
    std::fs::read_to_string(krate.join("Cargo.toml"))
        .ok()
        .and_then(|manifest| manifest.parse::<toml::Table>().ok())
        .and_then(|manifest| manifest.get("test")?.as_array().cloned())
        .is_some_and(|targets| {
            targets.iter().any(|target| {
                target.get("name").and_then(toml::Value::as_str) == Some("budget")
                    && target.get("test").and_then(toml::Value::as_bool) == Some(false)
            })
        })
}

#[test]
fn latency_budgets_run_apart_from_the_default_test_run() {
    report(latency_budgets_in_the_default_run(&workspace_root()));
}

#[test]
fn integration_tests_link_one_binary_per_crate() {
    report(integration_tests_outside_one_binary(&workspace_root()));
}

/// The lines of `text` that compile in a file from under a `tests` directory: a module at such a
/// path, or one of the `include` macros naming one, however nested or wrapped.
fn test_inclusions(text: &str) -> Vec<usize> {
    let mut lines: Vec<usize> = ["include!(", "include_bytes!(", "include_str!(", "path ="]
        .iter()
        .flat_map(|inclusion| text.match_indices(inclusion))
        .filter(|(at, _)| names_a_tests_directory_before_its_end(&text[*at..]))
        .map(|(at, _)| text[..at].matches('\n').count() + 1)
        .collect();
    lines.sort_unstable();
    lines.dedup();
    lines
}

/// Whether a path quoted before the inclusion's end — the next `;`, `]` or `}` — has a `tests`
/// directory in it.
fn names_a_tests_directory_before_its_end(inclusion: &str) -> bool {
    let end = inclusion.find([';', ']', '}']).unwrap_or(inclusion.len());
    inclusion[..end].split('"').skip(1).step_by(2).any(|path| {
        path.split(['/', '\\'])
            .any(|directory| directory == "tests")
    })
}

#[test]
fn shipped_code_never_compiles_in_what_the_tests_hold() {
    let mut violations = Vec::new();
    for file in sources().iter().filter(|f| !f.is_a_test) {
        for line in &file.test_inclusions {
            violations.push(format!(
                "{}:{} compiles in a file from under tests/ — what the tests hold never ships",
                file.path.display(),
                line
            ));
        }
    }

    report(violations);
}

#[test]
fn including_bytes_from_under_tests_compiles_in_what_the_tests_hold() {
    assert_eq!(
        test_inclusions(r#"const ROOT: &[u8] = include_bytes!("../tests/it/root.json");"#),
        vec![1]
    );
}

#[test]
fn a_module_at_a_path_under_tests_compiles_in_what_the_tests_hold() {
    assert_eq!(
        test_inclusions(r#"#[path = "../tests/it/own_sigstore.rs"] mod own_sigstore;"#),
        vec![1]
    );
}

#[test]
fn including_from_under_tests_inside_another_macro_compiles_in_what_the_tests_hold() {
    assert_eq!(
        test_inclusions(
            r#"const ROOTS: Vec<&[u8]> = vec![include_bytes!("../tests/it/root.json")];"#
        ),
        vec![1]
    );
}

#[test]
fn including_from_under_tests_in_a_macro_definition_compiles_in_what_the_tests_hold() {
    assert_eq!(
        test_inclusions(r#"macro_rules! root { () => { include_str!("../tests/it/root.json") } }"#),
        vec![1]
    );
}

#[test]
fn a_module_at_a_conditional_path_under_tests_compiles_in_what_the_tests_hold() {
    assert_eq!(
        test_inclusions(
            r#"#[cfg_attr(test, path = "../tests/it/own_sigstore.rs")] mod own_sigstore;"#
        ),
        vec![1]
    );
}

#[test]
fn including_from_a_directory_merely_ending_in_tests_compiles_in_nothing_the_tests_hold() {
    assert_eq!(
        test_inclusions(r#"const RULES: &str = include_str!("contests/rules.md");"#),
        Vec::<usize>::new()
    );
}

#[test]
fn including_from_under_tests_with_the_path_on_the_next_line_compiles_in_what_the_tests_hold() {
    assert_eq!(
        test_inclusions(
            "const ROOT: &str =\n    include_str!(\n        \"../tests/it/root.json\"\n    );"
        ),
        vec![2]
    );
}

#[test]
fn including_a_file_beside_the_source_compiles_in_nothing_the_tests_hold() {
    assert_eq!(
        test_inclusions(r#"const ROOT: &[u8] = include_bytes!("sigstore_trusted_root.json");"#),
        Vec::<usize>::new()
    );
}

/// Where a file merges an API document: `.merge(…openapi())`, as a router's `.merge(…)` never is.
fn document_merges(parsed: &syn::File) -> Vec<usize> {
    let mut merges = DocumentMerges::default();
    merges.visit_file(parsed);
    merges.lines
}

#[derive(Default)]
struct DocumentMerges {
    lines: Vec<usize>,
}

impl<'ast> Visit<'ast> for DocumentMerges {
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let is_document = matches!(
            call.args.first(),
            Some(syn::Expr::Call(syn::ExprCall { func, .. }))
                if matches!(func.as_ref(), syn::Expr::Path(path)
                    if path.path.segments.last().is_some_and(|last| last.ident == "openapi"))
        );
        if call.method == "merge" && is_document {
            self.lines.push(call.method.span().start().line);
        }
        visit::visit_expr_method_call(self, call);
    }
}

#[test]
fn only_vauban_openapi_folds_api_documents() {
    let files = sources();
    let mut violations = Vec::new();

    for file in files.iter().filter(|f| f.krate != "vauban_openapi") {
        for line in &file.document_merges {
            violations.push(format!(
                "{}:{} merges an API document — fold it with `vauban_openapi::fold`, which refuses a \
                 schema name defined twice differently",
                file.path.display(),
                line
            ));
        }
    }

    report(violations);
}

fn merges_in(source: &str) -> Vec<usize> {
    document_merges(&syn::parse_file(source).expect("parsable source"))
}

#[test]
fn merging_a_context_s_document_is_a_fold() {
    assert_eq!(
        merges_in("fn f() { contexts.merge(policy_http::openapi()); }"),
        vec![1]
    );
}

#[test]
fn merging_a_router_is_no_fold() {
    assert_eq!(
        merges_in("fn f() { app.merge(session::router(api)); }"),
        Vec::<usize>::new()
    );
}

#[test]
fn no_context_queries_a_table_another_context_keeps() {
    let mut violations = Vec::new();
    for file in sources().iter().filter(|f| {
        f.bucket == Bucket::Context && f.path.components().any(|part| part.as_os_str() == "src")
    }) {
        for (owner, tables) in OWNED_TABLES {
            if file.krate == owner {
                continue;
            }
            for (line, table) in &file.tables {
                if tables.contains(&table.as_str()) {
                    violations.push(format!(
                        "{}:{line} queries `{table}`, which {owner} keeps",
                        file.path.display()
                    ));
                }
            }
        }
    }
    report(violations);
}

/// The constants of `parsed` that name an advisory lock: every `i64` of a file that takes one.
fn advisory_locks(text: &str, parsed: &syn::File) -> Vec<(usize, i64)> {
    if !text.contains("advisory_lock") && !text.contains("advisory_xact_lock") {
        return Vec::new();
    }
    parsed
        .items
        .iter()
        .filter_map(|item| {
            let syn::Item::Const(constant) = item else {
                return None;
            };
            let syn::Expr::Lit(value) = &*constant.expr else {
                return None;
            };
            let syn::Lit::Int(number) = &value.lit else {
                return None;
            };
            let is_i64 = constant.ty.to_token_stream().to_string() == "i64";
            let line = constant.ident.span().start().line;
            is_i64.then(|| Some((line, number.base10_parse().ok()?)))?
        })
        .collect()
}

#[test]
fn no_two_advisory_locks_share_a_number() {
    let mut taken: HashMap<i64, String> = HashMap::new();
    let mut violations = Vec::new();
    for file in sources().iter().filter(|f| !f.is_a_test) {
        for (line, number) in &file.advisory_locks {
            let here = format!("{}:{line}", file.path.display());
            if let Some(first) = taken.insert(*number, here.clone()) {
                violations.push(format!(
                    "{here} and {first} name two advisory locks {number:#x} — whoever takes one waits for the other"
                ));
            }
        }
    }
    report(violations);
}

#[test]
fn a_number_named_beside_an_advisory_lock_is_that_lock_s() {
    let source = "const TURN: i64 = 0x00_2a;\nconst TAKEN: &str = \"SELECT pg_advisory_lock($1)\";";
    let parsed = syn::parse_file(source).expect("parsable source");

    assert_eq!(advisory_locks(source, &parsed), vec![(1, 42)]);
}
