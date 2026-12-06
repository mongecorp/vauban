//! Where a registered waiver stands at a moment: what the register shows beside it (VFR-15).

use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use vauban_policy::domain::{
    RegisteredWaiver, Waiver, WaiverEnd, WaiverRequest, WaiverScope, WaiverStanding,
};

const GRANTED: OffsetDateTime = datetime!(2026-12-01 12:00 UTC);

fn registered(expires_in: Duration, ended: Option<WaiverEnd>) -> RegisteredWaiver {
    let waiver = Waiver::grant(
        WaiverRequest {
            advisory: "CVE-2026-1234".to_owned(),
            scope: WaiverScope::Artefact {
                artefact: "sha256:aaaa".to_owned(),
            },
            authority: uuid::Uuid::nil(),
            justification: "Not reachable from the service".to_owned(),
            expires_at: GRANTED + expires_in,
        },
        GRANTED,
    )
    .expect("a justified waiver within the cap");
    RegisteredWaiver { waiver, ended }
}

#[test]
fn a_waiver_far_from_its_expiry_stands_in_force() {
    let waiver = registered(Duration::days(30), None);
    assert_eq!(waiver.standing(GRANTED), WaiverStanding::InForce);
}

#[test]
fn a_waiver_lapsing_within_its_notice_stands_expiring() {
    let waiver = registered(Duration::days(30), None);
    let now = GRANTED + Duration::days(25);
    assert_eq!(waiver.standing(now), WaiverStanding::Expiring);
}

#[test]
fn a_waiver_past_its_expiry_not_yet_lapsed_stands_expired() {
    let waiver = registered(Duration::days(30), None);
    let now = GRANTED + Duration::days(31);
    assert_eq!(waiver.standing(now), WaiverStanding::Expired);
}

#[test]
fn a_revoked_waiver_stands_revoked_whenever_it_would_have_expired() {
    let revoked = WaiverEnd::Revoked {
        at: GRANTED + Duration::days(2),
    };
    let waiver = registered(Duration::days(30), Some(revoked));
    assert_eq!(
        waiver.standing(GRANTED + Duration::days(3)),
        WaiverStanding::Ended(revoked)
    );
}
