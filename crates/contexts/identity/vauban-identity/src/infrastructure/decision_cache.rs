//! The decision cache: per replica, by *(principal, action, resource)*, permitted
//! and denied alike, expiring and never invalidated.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use tokio::time::Instant;
use vauban_identity_contract::{
    Action, Authorisation, AuthorisationError, Decision, PrincipalId, Reach, Resource,
};

/// However long a cache is asked to keep a decision, it keeps it no longer than this.
pub const LONGEST_LIFETIME: Duration = Duration::from_secs(2);

pub const DEFAULT_LIFETIME: Duration = Duration::from_secs(1);

/// Past this many decisions kept, the expired ones are swept out before another is kept.
const SWEEP_ABOVE: usize = 10_000;

type Key = (PrincipalId, Action, Resource);

pub struct CachedAuthorisation<A> {
    authorisation: A,
    lifetime: Duration,
    decisions: Mutex<HashMap<Key, (Decision, Instant)>>,
}

impl<A> CachedAuthorisation<A> {
    pub fn new(authorisation: A, lifetime: Duration) -> Self {
        Self {
            authorisation,
            lifetime: lifetime.min(LONGEST_LIFETIME),
            decisions: Mutex::new(HashMap::new()),
        }
    }

    fn kept(&self, key: &Key) -> Option<Decision> {
        let decisions = self
            .decisions
            .lock()
            .expect("no check panics holding the cache");
        let (decision, expires) = decisions.get(key)?;
        (Instant::now() < *expires).then(|| decision.clone())
    }

    fn keep(&self, key: Key, decision: &Decision) {
        let now = Instant::now();
        let mut decisions = self
            .decisions
            .lock()
            .expect("no check panics holding the cache");
        if decisions.len() >= SWEEP_ABOVE {
            decisions.retain(|_, (_, expires)| now < *expires);
        }
        decisions.insert(key, (decision.clone(), now + self.lifetime));
    }
}

impl<A: Authorisation> Authorisation for CachedAuthorisation<A> {
    async fn check(
        &self,
        actor: PrincipalId,
        action: Action,
        resource: Resource,
    ) -> Result<Decision, AuthorisationError> {
        let key = (actor, action, resource);
        if let Some(decision) = self.kept(&key) {
            return Ok(decision);
        }
        let decision = self.authorisation.check(actor, action, resource).await?;
        self.keep(key, &decision);
        Ok(decision)
    }

    /// What is kept is answered from the cache; the rest is asked about together, then kept.
    async fn check_among(
        &self,
        actor: PrincipalId,
        action: Action,
        resources: &[Resource],
    ) -> Result<Vec<Decision>, AuthorisationError> {
        let mut decisions: Vec<Option<Decision>> = resources
            .iter()
            .map(|resource| self.kept(&(actor, action, *resource)))
            .collect();
        let unkept: Vec<Resource> = resources
            .iter()
            .zip(&decisions)
            .filter(|(_, kept)| kept.is_none())
            .map(|(resource, _)| *resource)
            .collect();
        let mut decided = self
            .authorisation
            .check_among(actor, action, &unkept)
            .await?
            .into_iter();
        for (resource, slot) in resources.iter().zip(&mut decisions) {
            if slot.is_none() {
                let decision = decided
                    .next()
                    .expect("one decision is reached per resource asked about");
                self.keep((actor, action, *resource), &decision);
                *slot = Some(decision);
            }
        }
        Ok(decisions.into_iter().flatten().collect())
    }
}

/// Reach is never kept: it decides nothing, and is asked once per listing.
impl<A: Reach> Reach for CachedAuthorisation<A> {
    async fn reached(
        &self,
        actor: PrincipalId,
        action: Action,
    ) -> Result<Vec<uuid::Uuid>, AuthorisationError> {
        self.authorisation.reached(actor, action).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use vauban_identity_contract::Outcome;

    use super::*;

    /// Permits whoever it is told to, and counts how often it is asked.
    struct Counted {
        permits: Mutex<bool>,
        is_failing: bool,
        asked: AtomicUsize,
    }

    impl Counted {
        fn permitting(permits: bool) -> Self {
            Self {
                permits: Mutex::new(permits),
                is_failing: false,
                asked: AtomicUsize::new(0),
            }
        }

        fn asked(&self) -> usize {
            self.asked.load(Ordering::SeqCst)
        }
    }

    impl Authorisation for &Counted {
        async fn check(
            &self,
            actor: PrincipalId,
            action: Action,
            resource: Resource,
        ) -> Result<Decision, AuthorisationError> {
            self.asked.fetch_add(1, Ordering::SeqCst);
            if self.is_failing {
                return Err(AuthorisationError::Unavailable("down".into()));
            }
            Ok(if *self.permits.lock().unwrap() {
                Decision::permitted(actor, action, resource)
            } else {
                Decision::denied(actor, action, resource)
            })
        }
    }

    fn someone() -> PrincipalId {
        PrincipalId::from_uuid(uuid::Uuid::now_v7())
    }

    fn repository() -> Resource {
        Resource::repository(uuid::Uuid::now_v7())
    }

    #[tokio::test(start_paused = true)]
    async fn one_image_pull_is_one_real_check_and_the_rest_cached() {
        let adapter = Counted::permitting(true);
        let cache = CachedAuthorisation::new(&adapter, DEFAULT_LIFETIME);
        let (actor, resource) = (someone(), repository());

        for _ in 0..20 {
            cache.check(actor, Action::Read, resource).await.unwrap();
        }

        assert_eq!(adapter.asked(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_check_among_many_asks_only_about_what_is_not_kept() {
        let adapter = Counted::permitting(true);
        let cache = CachedAuthorisation::new(&adapter, DEFAULT_LIFETIME);
        let (actor, kept, new) = (someone(), repository(), repository());
        cache.check(actor, Action::Read, kept).await.unwrap();

        cache
            .check_among(actor, Action::Read, &[kept, new])
            .await
            .unwrap();

        assert_eq!(adapter.asked(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_check_among_many_keeps_what_it_decided() {
        let adapter = Counted::permitting(true);
        let cache = CachedAuthorisation::new(&adapter, DEFAULT_LIFETIME);
        let (actor, resource) = (someone(), repository());
        cache
            .check_among(actor, Action::Read, &[resource])
            .await
            .unwrap();

        cache.check(actor, Action::Read, resource).await.unwrap();

        assert_eq!(adapter.asked(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_denial_is_kept_as_a_permission_is() {
        let adapter = Counted::permitting(false);
        let cache = CachedAuthorisation::new(&adapter, DEFAULT_LIFETIME);
        let (actor, resource) = (someone(), repository());

        cache.check(actor, Action::Read, resource).await.unwrap();
        let again = cache.check(actor, Action::Read, resource).await.unwrap();

        assert_eq!((again.outcome(), adapter.asked()), (Outcome::Denied, 1));
    }

    #[tokio::test(start_paused = true)]
    async fn a_revoked_permission_is_refused_once_its_lifetime_is_over() {
        let adapter = Counted::permitting(true);
        let cache = CachedAuthorisation::new(&adapter, DEFAULT_LIFETIME);
        let (actor, resource) = (someone(), repository());
        cache.check(actor, Action::Read, resource).await.unwrap();
        *adapter.permits.lock().unwrap() = false;

        tokio::time::advance(DEFAULT_LIFETIME).await;
        let after = cache.check(actor, Action::Read, resource).await.unwrap();

        assert_eq!(after.outcome(), Outcome::Denied);
    }

    #[tokio::test(start_paused = true)]
    async fn no_lifetime_asked_for_outlasts_two_seconds() {
        let adapter = Counted::permitting(true);
        let cache = CachedAuthorisation::new(&adapter, Duration::from_secs(60));
        let (actor, resource) = (someone(), repository());
        cache.check(actor, Action::Read, resource).await.unwrap();

        tokio::time::advance(LONGEST_LIFETIME).await;
        cache.check(actor, Action::Read, resource).await.unwrap();

        assert_eq!(adapter.asked(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn each_principal_action_and_resource_is_decided_apart() {
        let adapter = Counted::permitting(true);
        let cache = CachedAuthorisation::new(&adapter, DEFAULT_LIFETIME);
        let (actor, resource) = (someone(), repository());

        cache.check(actor, Action::Read, resource).await.unwrap();
        cache
            .check(someone(), Action::Read, resource)
            .await
            .unwrap();
        cache.check(actor, Action::Write, resource).await.unwrap();
        cache
            .check(actor, Action::Read, repository())
            .await
            .unwrap();

        assert_eq!(adapter.asked(), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failure_is_never_kept() {
        let adapter = Counted {
            is_failing: true,
            ..Counted::permitting(true)
        };
        let cache = CachedAuthorisation::new(&adapter, DEFAULT_LIFETIME);
        let (actor, resource) = (someone(), repository());

        assert!(cache.check(actor, Action::Read, resource).await.is_err());
        assert!(cache.check(actor, Action::Read, resource).await.is_err());

        assert_eq!(adapter.asked(), 2);
    }
}
