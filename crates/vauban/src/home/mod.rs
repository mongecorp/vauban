mod identity;
mod install;
mod intel;
mod policy;
mod registry;

use vauban_api::{HomeAffordances, HomeOffers};

/// What the home offers once every context has offered its own resources.
pub(crate) fn offered() -> HomeOffers {
    let to_everyone = served();
    let mut to_administrators = to_everyone.clone();
    identity::offer_to_administrators(&mut to_administrators);
    install::offer_to_administrators(&mut to_administrators);
    intel::offer_to_administrators(&mut to_administrators);
    HomeOffers {
        to_everyone,
        to_administrators,
    }
}

fn served() -> HomeAffordances {
    let mut home = HomeAffordances::default();
    identity::offer(&mut home);
    install::offer(&mut home);
    intel::offer(&mut home);
    policy::offer(&mut home);
    registry::offer(&mut home);
    home
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    const ADMINISTERED: [(&str, &str); 11] = [
        ("advisoryFeeds", "/api/advisory-feeds"),
        ("affected", "/api/advisories/{id}/affected"),
        ("audit", "/api/audit"),
        ("cacheSignals", "/api/cache-signals"),
        ("gettingStarted", "/api/getting-started"),
        ("invitations", "/api/invitations"),
        ("outboundDestinations", "/api/outbound-destinations"),
        ("principals", "/api/principals"),
        ("secondFactorPolicy", "/api/second-factor-policy"),
        ("serviceAccounts", "/api/service-accounts"),
        ("signUpRequests", "/api/sign-up-requests"),
    ];

    fn as_json(affordances: HomeAffordances) -> Value {
        serde_json::to_value(affordances).expect("the home serializes")
    }

    #[test]
    fn leads_an_administrator_to_administering_the_install() {
        let home = as_json(offered().to_administrators);

        for (administered, href) in ADMINISTERED {
            assert_eq!(
                home[administered],
                json!({ "method": "GET", "href": href }),
                "{administered}"
            );
        }
    }

    #[test]
    fn offers_everyone_else_nothing_to_administer() {
        let home = as_json(offered().to_everyone);

        for (administered, _) in ADMINISTERED {
            assert_eq!(home.get(administered), None, "{administered}");
        }
    }
}
