//! A decompression bomb is stopped at the inflated size limit within its time budget.

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::support::bomb;
use vauban_composition::application::port::{LayerTraversal, TraversalError};
use vauban_composition::contract::Limit;
use vauban_composition::domain::TraversalLimits;
use vauban_composition::infrastructure::StoredLayerTraversal;

use crate::support::MemoryStore;

async fn crossed_limit(layers: &[Vec<u8>], limits: TraversalLimits) -> Limit {
    let (store, digests) = MemoryStore::of(layers);
    match StoredLayerTraversal::new(Arc::new(store), limits)
        .traverse(&digests)
        .await
    {
        Err(TraversalError::LimitCrossed { limit, .. }) => limit,
        other => panic!("expected a crossed limit, got {other:?}"),
    }
}

#[tokio::test]
async fn a_decompression_bomb_is_stopped_at_the_inflated_size_limit() {
    let limits = TraversalLimits {
        inflated_bytes_per_layer: 16 << 20,
        ..TraversalLimits::default()
    };
    let layers = [bomb(1 << 30)];
    let started = Instant::now();
    let limit = crossed_limit(&layers, limits).await;
    assert_eq!(limit, Limit::InflatedBytesPerLayer);
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn an_image_of_many_layers_built_to_exhaust_the_analysis_is_stopped_at_the_image_budget() {
    let limits = TraversalLimits {
        inflated_bytes_per_layer: 16 << 20,
        inflated_bytes_per_image: 64 << 20,
        ..TraversalLimits::default()
    };
    let layers = vec![bomb(15 << 20); 64];
    let started = Instant::now();
    let limit = crossed_limit(&layers, limits).await;
    assert_eq!(limit, Limit::InflatedBytesPerImage);
    assert!(started.elapsed() < Duration::from_secs(1));
}
