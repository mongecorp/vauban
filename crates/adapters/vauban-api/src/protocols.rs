//! The ecosystem protocols Vauban serves, each under a prefix of its own, assembled beside its
//! own API.

use axum::Router;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::IntoResponse;

/// An ecosystem protocol's routes, and the prefix no other protocol may answer under.
pub struct ProtocolRoutes {
    pub prefix: &'static str,
    pub router: Router,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("two ecosystem protocols answer under {0}")]
pub struct SharedPrefix(pub &'static str);

/// Every protocol, each under its own prefix; refused when two share one.
pub fn protocols(served: Vec<ProtocolRoutes>) -> Result<Router, SharedPrefix> {
    let mut prefixes = std::collections::HashSet::new();
    let mut router = Router::new();
    for protocol in served {
        if !prefixes.insert(protocol.prefix) {
            return Err(SharedPrefix(protocol.prefix));
        }
        router = router.merge(confined(protocol));
    }
    Ok(router)
}

/// The protocol's routes, answering only at its prefix and below it.
fn confined(protocol: ProtocolRoutes) -> Router {
    let prefix = protocol.prefix;
    protocol.router.route_layer(middleware::from_fn(
        move |request: Request, next: Next| async move {
            let path = request.uri().path();
            let is_under_prefix = path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
            match is_under_prefix {
                true => next.run(request).await,
                false => StatusCode::NOT_FOUND.into_response(),
            }
        },
    ))
}

#[cfg(test)]
mod tests {
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode};
    use axum::routing::get;
    use tower::ServiceExt;

    use super::*;

    fn answering(path: &'static str, answer: &'static str) -> Router {
        Router::new().route(path, get(move || async move { answer }))
    }

    async fn status_at(router: Router, uri: &str) -> StatusCode {
        router
            .oneshot(Request::get(uri).body(Body::empty()).unwrap())
            .await
            .unwrap()
            .status()
    }

    async fn body_at(router: Router, uri: &str) -> String {
        let response = router
            .oneshot(Request::get(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn serves_a_second_ecosystem_beside_the_first_each_under_its_prefix() {
        let served = protocols(vec![
            ProtocolRoutes {
                prefix: "/v2",
                router: answering("/v2/{*path}", "oci"),
            },
            ProtocolRoutes {
                prefix: "/npm",
                router: answering("/npm/{*path}", "npm"),
            },
        ])
        .expect("each prefix is its own");

        assert_eq!(
            (
                body_at(served.clone(), "/v2/team/app/tags/list").await,
                body_at(served, "/npm/left-pad").await
            ),
            ("oci".to_owned(), "npm".to_owned())
        );
    }

    #[test]
    fn refuses_two_protocols_on_one_prefix() {
        let refused = protocols(vec![
            ProtocolRoutes {
                prefix: "/v2",
                router: answering("/v2/{*path}", "oci"),
            },
            ProtocolRoutes {
                prefix: "/v2",
                router: Router::new(),
            },
        ]);

        assert_eq!(refused.err(), Some(SharedPrefix("/v2")));
    }

    #[tokio::test]
    async fn a_protocol_answers_nothing_outside_its_prefix() {
        let served = protocols(vec![ProtocolRoutes {
            prefix: "/npm",
            router: answering("/v2/{*path}", "npm"),
        }])
        .expect("one prefix");

        assert_eq!(
            status_at(served, "/v2/team/app/tags/list").await,
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn a_protocol_answers_at_its_prefix_with_a_trailing_slash() {
        let served = protocols(vec![ProtocolRoutes {
            prefix: "/v2",
            router: answering("/v2/", "oci"),
        }])
        .expect("one prefix");

        assert_eq!(body_at(served, "/v2/").await, "oci");
    }

    #[tokio::test]
    async fn a_protocol_does_not_answer_under_a_longer_name_that_starts_like_its_prefix() {
        let served = protocols(vec![ProtocolRoutes {
            prefix: "/npm",
            router: answering("/npmjs/{*path}", "npm"),
        }])
        .expect("one prefix");

        assert_eq!(
            status_at(served, "/npmjs/left-pad").await,
            StatusCode::NOT_FOUND
        );
    }
}
