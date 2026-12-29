//! The requests made of the durable store, counted and timed as they end.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use aws_sdk_s3::config::interceptors::{
    BeforeTransmitInterceptorContextRef, FinalizerInterceptorContextRef,
};
use aws_sdk_s3::config::{ConfigBag, Intercept, RuntimeComponents};
use aws_sdk_s3::error::BoxError;
use aws_smithy_types::config_bag::{Storable, StoreReplace};
use vauban_telemetry::{Durations, Kind, Label, Sample};

const NOT_FOUND: u16 = 404;

#[derive(Debug, Default)]
struct Requests {
    durations: Durations,
    failed: AtomicU64,
}

/// What this process asked of the durable store, however many clients it asks through.
#[derive(Debug, Default)]
pub struct StoreRequests {
    reads: Requests,
    writes: Requests,
}

impl StoreRequests {
    pub fn samples(&self) -> Vec<Sample> {
        [("read", &self.reads), ("write", &self.writes)]
            .into_iter()
            .flat_map(|(operation, requests)| {
                let labels = [(Label::Operation, operation)];
                let failed = Sample {
                    name: "vauban_store_requests_failed_total",
                    help: "Requests the durable store failed or refused, or never answered; a blob it does not hold is no failure.",
                    kind: Kind::Counter,
                    value: requests.failed.load(Ordering::Relaxed) as f64,
                    labels: labels.to_vec(),
                };
                let mut samples = requests.durations.samples(
                    "vauban_store_request_duration_seconds",
                    "Time the durable store took to answer a request, retries included; what is then read of a blob is left out.",
                    &labels,
                );
                samples.push(failed);
                samples
            })
            .collect()
    }
}

/// Counts in the requests given what a client asks of the store.
#[derive(Debug)]
pub(super) struct Counting(pub(super) Arc<StoreRequests>);

#[derive(Debug)]
struct Asked {
    at: Instant,
    is_read: bool,
}

impl Storable for Asked {
    type Storer = StoreReplace<Self>;
}

impl Intercept for Counting {
    fn name(&self) -> &'static str {
        "Counting"
    }

    fn read_after_serialization(
        &self,
        context: &BeforeTransmitInterceptorContextRef<'_>,
        _: &RuntimeComponents,
        config: &mut ConfigBag,
    ) -> Result<(), BoxError> {
        config.interceptor_state().store_put(Asked {
            at: Instant::now(),
            is_read: matches!(context.request().method(), "GET" | "HEAD"),
        });
        Ok(())
    }

    fn read_after_execution(
        &self,
        context: &FinalizerInterceptorContextRef<'_>,
        _: &RuntimeComponents,
        config: &mut ConfigBag,
    ) -> Result<(), BoxError> {
        let Some(asked) = config.load::<Asked>() else {
            return Ok(());
        };
        let requests = if asked.is_read {
            &self.0.reads
        } else {
            &self.0.writes
        };
        requests.durations.count(asked.at.elapsed());
        let is_answered = context.response().is_some_and(|response| {
            response.status().is_success() || response.status().as_u16() == NOT_FOUND
        });
        if !is_answered {
            requests.failed.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }
}
