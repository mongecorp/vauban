//! `/metrics` tells whether the database and the durable store answer, whoever asks for them.

use std::time::{Duration, Instant};

use crate::served_registry::ServedRegistry;

/// Longer than two checks are apart.
const PATIENCE: Duration = Duration::from_secs(45);

/// What `/metrics` answers once it holds `series`, or when patience runs out.
async fn metrics_once_holding(registry: &ServedRegistry, series: &str) -> String {
    let asked = Instant::now();
    loop {
        let metrics = registry.reads_anonymously("/metrics").body;
        if metrics.contains(series) || asked.elapsed() > PATIENCE {
            return metrics;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test]
async fn an_install_whose_database_and_store_answer_says_so_and_how_full_the_database_is() {
    let registry = ServedRegistry::holding(&["team/app"]).await;

    let metrics = metrics_once_holding(&registry, "\nvauban_store_answering 1\n").await;

    assert!(
        metrics.contains("\nvauban_store_answering 1\n"),
        "{metrics}"
    );
    assert!(
        metrics.contains("\nvauban_database_answering 1\n"),
        "{metrics}"
    );
    for measured in [
        "vauban_database_answer_seconds",
        "vauban_database_connections",
        "vauban_database_connections_limit",
        "vauban_database_size_bytes",
    ] {
        let series = format!("\n{measured} ");
        assert!(metrics.contains(&series), "{measured}{metrics}");
    }
}

#[tokio::test]
async fn an_install_that_loses_its_database_says_so() {
    let registry = ServedRegistry::holding(&["team/app"]).await;
    metrics_once_holding(&registry, "\nvauban_database_answering 1\n").await;

    registry.database.closes_to_vauban().await;

    let metrics = metrics_once_holding(&registry, "\nvauban_database_answering 0\n").await;
    assert!(
        metrics.contains("\nvauban_database_answering 0\n"),
        "{metrics}"
    );
}
