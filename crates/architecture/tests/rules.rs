use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use syn::UseTree;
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
    uses: Vec<(usize, String)>,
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

        let mut uses = Vec::new();
        for item in &parsed.items {
            if let syn::Item::Use(item_use) = item {
                let line = item_use.use_token.span.start().line;
                let mut collected = Vec::new();
                flatten(&item_use.tree, &mut Vec::new(), &mut collected);
                uses.extend(collected.into_iter().map(|u| (line, u)));
            }
        }

        files.push(SourceFile {
            layer: layer_of(&path, &crate_dir, &krate),
            bucket: bucket_of(&relative),
            path: relative,
            krate,
            uses,
        });
    }

    files
}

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
        for (line, path) in &file.uses {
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
        for (line, path) in &file.uses {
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
        for (line, path) in &file.uses {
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
        for (line, path) in &file.uses {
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
        for (line, path) in &file.uses {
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
