//! What `serve` sends its clients is held within the memory budget its metrics tell of.

use std::io::Read;

use crate::served_registry::ServedRegistry;

const APP: &str = "team/app";
/// More than the connection between `serve` and its client buffers.
const LARGE: usize = 24 * 1024 * 1024;

fn sampled(registry: &ServedRegistry, name: &str) -> f64 {
    let metrics = registry.asks("GET", "/metrics", "text/plain", b"").body;
    let sample = metrics
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '));
    sample.expect("serve tells it").parse().expect("a number")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_layer_holds_a_share_of_the_budget_until_its_client_has_read_it() {
    let registry = ServedRegistry::holding(&[APP]).await;
    let layer = registry.uploads(APP, &vec![7; LARGE]);
    assert!(sampled(&registry, "vauban_memory_budget_bytes") > 0.0);
    assert_eq!(sampled(&registry, "vauban_memory_budget_used_bytes"), 0.0);
    assert_eq!(sampled(&registry, "vauban_memory_budget_waiting"), 0.0);

    let mut pull = registry.starts_reading(&format!("/v2/{APP}/blobs/{layer}"));
    pull.read_exact(&mut [0; 1]).expect("serve answers");
    assert!(sampled(&registry, "vauban_memory_budget_used_bytes") > 0.0);

    pull.read_to_end(&mut Vec::new())
        .expect("the layer is read");
    assert_eq!(sampled(&registry, "vauban_memory_budget_used_bytes"), 0.0);
}
