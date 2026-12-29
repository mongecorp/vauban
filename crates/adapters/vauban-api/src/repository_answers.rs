//! What `serve` answered for each repository a scrape has named.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use vauban_telemetry::{Kind, Label, Sample};

use crate::answers::{READ, WRITE};

/// A repository that exists, and that a scrape may be told the name of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountedRepository {
    pub protocol: &'static str,
    pub name: String,
}

/// How a request was answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Served,
    Refused,
    Failed,
}

const OUTCOMES: [(Outcome, &str); 3] = [
    (Outcome::Served, "served"),
    (Outcome::Refused, "refused"),
    (Outcome::Failed, "failed"),
];

pub(crate) struct Counted {
    protocol: &'static str,
    name: &'static str,
    answered: [(&'static str, [AtomicU64; OUTCOMES.len()]); 2],
    sent_bytes: AtomicU64,
}

/// The requests answered for each repository, since a scrape first named it.
#[derive(Default)]
pub(crate) struct RepositoryAnswers(RwLock<Vec<Arc<Counted>>>);

impl RepositoryAnswers {
    /// Where a request is counted: the deepest repository named at or above what it asks for.
    pub(crate) fn counted_at(&self, protocol: &str, path: &str) -> Option<Arc<Counted>> {
        let counted = self.0.read().unwrap_or_else(PoisonError::into_inner);
        counted
            .iter()
            .filter(|counted| counted.protocol == protocol && is_at_or_below(path, counted.name))
            .max_by_key(|counted| counted.name.len())
            .cloned()
    }

    /// What was answered for `repositories`; one named for the first time is counted from now on.
    pub(crate) fn samples_of(&self, repositories: &[CountedRepository]) -> Vec<Sample> {
        let mut counted = self.0.write().unwrap_or_else(PoisonError::into_inner);
        repositories
            .iter()
            .flat_map(|repository| {
                let known = counted.iter().position(|counted| counted.is_of(repository));
                let position = known.unwrap_or_else(|| {
                    counted.push(Arc::new(Counted::of(repository)));
                    counted.len() - 1
                });
                counted[position].samples()
            })
            .collect()
    }
}

impl Counted {
    /// Its name is kept for as long as the process runs, as a label's value is.
    fn of(repository: &CountedRepository) -> Self {
        Self {
            protocol: repository.protocol,
            name: repository.name.clone().leak(),
            answered: [READ, WRITE].map(|operation| (operation, Default::default())),
            sent_bytes: AtomicU64::new(0),
        }
    }

    fn is_of(&self, repository: &CountedRepository) -> bool {
        self.protocol == repository.protocol && self.name == repository.name
    }

    pub(crate) fn count(&self, operation: &str, outcome: Outcome, sent: u64) {
        let mut answered = self.answered.iter();
        if let Some((_, outcomes)) = answered.find(|(known, _)| *known == operation) {
            outcomes[outcome as usize].fetch_add(1, Ordering::Relaxed);
        }
        self.sent_bytes.fetch_add(sent, Ordering::Relaxed);
    }

    fn samples(&self) -> Vec<Sample> {
        let labels = vec![
            (Label::Protocol, self.protocol),
            (Label::Repository, self.name),
        ];
        let answered = self.answered.iter().flat_map(|(operation, outcomes)| {
            let named = OUTCOMES.iter().zip(outcomes);
            named.map(|((_, outcome), answered)| Sample {
                name: "vauban_repository_requests_total",
                help: "Requests answered for a repository, by what they do and how it ended: refused is the client's, failed is serve's or an upstream's.",
                kind: Kind::Counter,
                value: answered.load(Ordering::Relaxed) as f64,
                labels: [
                    labels.clone(),
                    vec![(Label::Operation, *operation), (Label::Outcome, *outcome)],
                ]
                .concat(),
            })
        });
        let sent = Sample {
            name: "vauban_repository_sent_bytes_total",
            help: "Bytes of the answers a repository's downloads were given, as their length announced them.",
            kind: Kind::Counter,
            value: self.sent_bytes.load(Ordering::Relaxed) as f64,
            labels: labels.clone(),
        };
        answered.chain([sent]).collect()
    }
}

fn is_at_or_below(path: &str, name: &str) -> bool {
    path.strip_prefix(name)
        .is_some_and(|below| below.starts_with('/'))
}
