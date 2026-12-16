//! `/api` as each caller is offered it: whoever administers the install is led to administering
//! it, and everyone else only to what they may follow.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, header};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use vauban_identity_contract::Sessions;

use crate::administration::{InstallAdministration, caller};
use crate::{ApiHome, HOME_PATH, HomeAffordances};

/// What the home offers whoever administers the install, and what it offers everyone else.
#[derive(Debug, Clone, Default)]
pub struct HomeOffers {
    pub to_everyone: HomeAffordances,
    pub to_administrators: HomeAffordances,
}

struct HomeApi<S, A> {
    offers: HomeOffers,
    sessions: S,
    administration: A,
}

async fn offered<S: Sessions, A: InstallAdministration>(
    State(api): State<Arc<HomeApi<S, A>>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let affordances = if is_administering(&api, &headers).await {
        &api.offers.to_administrators
    } else {
        &api.offers.to_everyone
    };
    (
        [(header::CACHE_CONTROL, "private, no-store")],
        Json(ApiHome {
            affordances: affordances.clone(),
        }),
    )
}

async fn is_administering<S: Sessions, A: InstallAdministration>(
    api: &HomeApi<S, A>,
    headers: &HeaderMap,
) -> bool {
    let caller = match caller(&api.sessions, headers).await {
        Ok(Some(caller)) => caller,
        Ok(None) => return false,
        Err(()) => {
            tracing::warn!("the home offers what everyone may: the session cannot be read");
            return false;
        }
    };
    api.administration
        .is_administering(&caller)
        .await
        .unwrap_or_else(|error| {
            tracing::warn!(%error, "the home offers what everyone may");
            false
        })
}

/// The home route, offering each caller what the composition root says it may follow.
pub fn offering_home_router<S, A>(offers: HomeOffers, sessions: S, administration: A) -> Router
where
    S: Sessions + 'static,
    A: InstallAdministration + 'static,
{
    Router::new()
        .route(HOME_PATH, get(offered::<S, A>))
        .with_state(Arc::new(HomeApi {
            offers,
            sessions,
            administration,
        }))
}

#[cfg(test)]
mod tests {
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, header};
    use axum::response::Response;
    use serde_json::{Value, json};
    use tower::ServiceExt;
    use vauban_identity_contract::{Caller, IdentityError, PrincipalId, Sessions};

    use super::*;
    use crate::administration::{AdministrationUndecidable, InstallAdministration};
    use crate::{Affordance, HomeAffordances};

    const SESSION: &str = "vauban_session=a-live-session";

    struct Session;

    impl Sessions for Session {
        async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
            Ok((cookie_header == SESSION)
                .then(|| Caller::unscoped(PrincipalId::from_uuid(uuid::Uuid::from_u128(7)))))
        }
    }

    struct Administering(Option<bool>);

    impl InstallAdministration for Administering {
        async fn is_administering(&self, _: &Caller) -> Result<bool, AdministrationUndecidable> {
            self.0
                .ok_or_else(|| AdministrationUndecidable("identity is down".into()))
        }
    }

    fn offers() -> HomeOffers {
        HomeOffers {
            to_everyone: HomeAffordances {
                artefacts: Some(Affordance::get("/api/artefacts")),
                ..HomeAffordances::default()
            },
            to_administrators: HomeAffordances {
                artefacts: Some(Affordance::get("/api/artefacts")),
                principals: Some(Affordance::get("/api/principals")),
                ..HomeAffordances::default()
            },
        }
    }

    async fn answer(is_administering: Option<bool>, cookie: Option<&str>) -> Response {
        let app = offering_home_router(offers(), Session, Administering(is_administering));
        let mut request = Request::get("/api");
        if let Some(cookie) = cookie {
            request = request.header("cookie", cookie);
        }
        app.oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    async fn home(is_administering: Option<bool>, cookie: Option<&str>) -> Value {
        let response = answer(is_administering, cookie).await;
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn leads_an_install_administrator_to_administering_it() {
        let home = home(Some(true), Some(SESSION)).await;

        assert_eq!(
            home["affordances"],
            json!({
                "artefacts": { "method": "GET", "href": "/api/artefacts" },
                "principals": { "method": "GET", "href": "/api/principals" },
            })
        );
    }

    #[tokio::test]
    async fn offers_a_principal_who_administers_nothing_only_what_everyone_may_follow() {
        let home = home(Some(false), Some(SESSION)).await;

        assert_eq!(
            home["affordances"],
            json!({ "artefacts": { "method": "GET", "href": "/api/artefacts" } })
        );
    }

    #[tokio::test]
    async fn offers_a_signed_out_visitor_only_what_everyone_may_follow() {
        let home = home(Some(true), None).await;

        assert_eq!(
            home["affordances"],
            json!({ "artefacts": { "method": "GET", "href": "/api/artefacts" } })
        );
    }

    #[tokio::test]
    async fn offers_only_what_everyone_may_follow_while_who_administers_cannot_be_decided() {
        let home = home(None, Some(SESSION)).await;

        assert_eq!(
            home["affordances"],
            json!({ "artefacts": { "method": "GET", "href": "/api/artefacts" } })
        );
    }

    #[tokio::test]
    async fn is_kept_by_no_shared_cache_since_it_answers_each_caller() {
        let response = answer(Some(true), Some(SESSION)).await;

        assert_eq!(
            response.headers().get(header::CACHE_CONTROL).unwrap(),
            "private, no-store"
        );
    }
}
