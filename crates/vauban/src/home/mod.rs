mod identity;
mod install;
mod intel;
mod policy;
mod provenance;
mod registry;

use vauban_api::{HomeAffordances, HomeOffers};

/// What the home offers once every context has offered its own resources.
pub(crate) fn offered() -> HomeOffers {
    let to_visitors = visited();
    let mut to_principals = to_visitors.clone();
    install::offer(&mut to_principals);
    intel::offer(&mut to_principals);
    policy::offer(&mut to_principals);
    provenance::offer(&mut to_principals);
    registry::offer(&mut to_principals);
    let mut to_administrators = to_principals.clone();
    identity::offer_to_administrators(&mut to_administrators);
    install::offer_to_administrators(&mut to_administrators);
    intel::offer_to_administrators(&mut to_administrators);
    HomeOffers {
        to_visitors,
        to_principals,
        to_administrators,
    }
}

/// What a signed-out visitor may follow: joining, and the addresses a client prints.
fn visited() -> HomeAffordances {
    let mut home = HomeAffordances::default();
    identity::offer_to_visitors(&mut home);
    policy::offer_to_visitors(&mut home);
    home
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    const ADMINISTERED: [(&str, &str); 11] = [
        ("advisoryFeeds", "/api/advisory-feeds"),
        ("audit", "/api/audit"),
        ("cacheSignals", "/api/cache-signals"),
        ("gettingStarted", "/api/getting-started"),
        ("invitations", "/api/invitations"),
        ("outboundDestinations", "/api/outbound-destinations"),
        ("passwordResets", "/api/password-resets"),
        ("principals", "/api/principals"),
        ("secondFactorPolicy", "/api/second-factor-policy"),
        ("serviceAccounts", "/api/service-accounts"),
        ("signUpRequests", "/api/sign-up-requests"),
    ];

    /// What a signed-out caller is refused with "sign in" when following.
    const SIGNED_IN_ONLY: [(&str, &str); 12] = [
        ("advisories", "/api/advisories"),
        ("affected", "/api/advisories/{id}/affected"),
        ("artefact", "/api/artefacts/{digest}"),
        ("artefacts", "/api/artefacts"),
        ("findings", "/api/findings"),
        ("frame", "/api/frame"),
        ("overview", "/api/overview"),
        ("policy", "/api/policy"),
        ("policyPreviews", "/api/policy-previews"),
        ("repositories", "/api/repositories"),
        ("repositoryTrust", "/api/repository-trust/{+name}"),
        ("waivers", "/api/waivers"),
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
    fn offers_a_principal_who_administers_nothing_nothing_to_administer() {
        let home = as_json(offered().to_principals);

        for (administered, _) in ADMINISTERED {
            assert_eq!(home.get(administered), None, "{administered}");
        }
    }

    #[test]
    fn offers_a_signed_out_visitor_nothing_that_asks_them_to_sign_in() {
        let home = as_json(offered().to_visitors);

        for (signed_in_only, _) in SIGNED_IN_ONLY {
            assert_eq!(home.get(signed_in_only), None, "{signed_in_only}");
        }
    }

    #[test]
    fn offers_a_signed_out_visitor_joining_and_the_addresses_a_client_prints() {
        let home = as_json(offered().to_visitors);

        assert_eq!(
            (
                &home["invitationAcceptances"]["href"],
                &home["passwordResetUses"]["href"],
                &home["passwordResetLookups"]["href"],
                &home["denial"]["href"],
                &home["verdict"]["href"]
            ),
            (
                &json!("/api/invitation-acceptances"),
                &json!("/api/password-reset-uses"),
                &json!("/api/password-reset-lookups"),
                &json!("/api/denials/{reference}"),
                &json!("/api/verdict{?repository,reference}")
            )
        );
    }

    #[test]
    fn leads_a_principal_to_what_a_signed_in_reader_follows() {
        let home = as_json(offered().to_principals);

        for (signed_in_only, href) in SIGNED_IN_ONLY {
            assert_eq!(
                home[signed_in_only]["href"],
                json!(href),
                "{signed_in_only}"
            );
        }
    }
}
