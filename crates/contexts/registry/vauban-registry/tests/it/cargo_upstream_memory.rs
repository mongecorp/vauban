//! An index file or a crate takes its share of the memory budget from before it is read, from the
//! upstream or from what is kept, until it is dropped.

use std::time::Duration;

use axum::Router;
use axum::routing::get;
use vauban_ecosystem::contract::CrateName;
use vauban_memory_budget::MemoryBudget;
use vauban_registry::application::port::{CrateUpstream, IndexFile, IndexFiles, IndexRead};
use vauban_registry::domain::{ListedCrate, RepositoryName, Upstream};
use vauban_registry::infrastructure::cargo_upstream::HttpCrateUpstream;
use vauban_registry::infrastructure::postgres::PostgresIndexFiles;

use crate::oci::Registry;

const LINES: [u8; 1000] = [b'\n'; 1000];

fn used(memory: &MemoryBudget) -> f64 {
    let samples = memory.samples();
    let used = samples
        .iter()
        .find(|sample| sample.name == "vauban_memory_budget_used_bytes");
    used.expect("the budget is sampled").value
}

async fn an_upstream() -> Upstream {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a local port");
    let address = listener.local_addr().expect("a bound address");
    let config = format!(r#"{{"dl":"http://{address}/crates"}}"#);
    let router = Router::new()
        .route("/config.json", get(|| async { config }))
        .fallback(|| async { LINES.to_vec() });
    tokio::spawn(async move { axum::serve(listener, router).await });
    format!("http://{address}").parse().expect("an upstream")
}

#[tokio::test]
async fn an_index_file_read_from_its_upstream_takes_its_size_until_it_is_dropped() {
    let memory = MemoryBudget::of(4000);
    let upstream = HttpCrateUpstream::default().within(memory.clone());
    let name = CrateName::filed_at("3/s/syn").expect("a crate name");

    let read = upstream.index_file(&an_upstream().await, &name, None).await;

    let Ok(IndexRead::Read(file)) = read else {
        panic!("the upstream serves it: {read:?}");
    };
    assert_eq!((&file.content[..], used(&memory)), (&LINES[..], 1000.0));
    drop(file);
    assert_eq!(used(&memory), 0.0);
}

async fn is_waiting(asked: impl Future) -> bool {
    tokio::time::timeout(Duration::from_millis(500), asked)
        .await
        .is_err()
}

#[tokio::test]
async fn a_crate_read_from_its_upstream_takes_its_size_until_it_is_dropped() {
    let memory = MemoryBudget::of(4000);
    let reading = HttpCrateUpstream::default().within(memory.clone());
    let line = br#"{"name":"syn","vers":"1.0.0","cksum":"aa"}"#;
    let syn = ListedCrate::listed_in(line, "syn", "1.0.0").expect("a listed crate");

    let read = reading.crate_file(&an_upstream().await, &syn).await;

    let Ok(Some(content)) = read else {
        panic!("the upstream serves it: {read:?}");
    };
    assert_eq!((&content[..], used(&memory)), (&LINES[..], 1000.0));
    drop(content);
    assert_eq!(used(&memory), 0.0);
}

#[tokio::test]
async fn an_index_file_is_kept_and_read_only_once_its_copies_fit_and_then_takes_its_size() {
    let name = format!("crates/{}", uuid::Uuid::now_v7().simple());
    let declared = format!("{name}=index.crates.io;ecosystem=cargo");
    let registry = Registry::declaring_all(&[declared]).await;
    let repository: RepositoryName = name.parse().expect("a repository name");
    let syn = CrateName::filed_at("3/s/syn").expect("a crate name");
    let memory = MemoryBudget::of(20_000);
    let kept = PostgresIndexFiles::new(registry.pool(), memory.clone());
    let file = IndexFile {
        content: LINES.to_vec().into(),
        entity_tag: None,
    };

    let taken = memory.share(18_500).await.expect("the budget is free");
    let writing = is_waiting(kept.keep(&repository, &syn, &file)).await;
    assert!(writing, "it was written with no room for its copies");
    drop(taken);
    let written = kept.keep(&repository, &syn, &file).await;
    written.expect("it is kept");

    let taken = memory.share(15_500).await.expect("the budget is free");
    let reading = is_waiting(kept.kept(&repository, &syn)).await;
    assert!(reading, "it was read with no room for its copies");
    drop(taken);

    let read = kept.kept(&repository, &syn).await.expect("it is readable");
    assert_eq!(used(&memory), 1000.0);
    drop(read);
    assert_eq!(used(&memory), 0.0);
}
