//! `/api`: the entry to Vauban's own APIs, naming what this install serves and nothing about the
//! caller, so a client never builds a URL.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};

use serde_json::{Value, json};

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const AUDIT: &str = "postgres://vauban_audit_writer:audit_pw@localhost:5432/vauban";

struct Serving {
    process: Child,
    address: String,
}

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = Command::new("kill")
            .args(["-TERM", &self.process.id().to_string()])
            .status();
        let _ = self.process.wait();
    }
}

/// `vauban serve` on a free port, with the audit database only when `audit` names one.
fn serving(audit: Option<&str>) -> Serving {
    let database = std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned());
    let mut command = Command::new(env!("CARGO_BIN_EXE_vauban"));
    command
        .args(["serve", "--listen", "127.0.0.1:0"])
        .env("DATABASE_URL", database)
        .env_remove("VAUBAN_AUDIT_DATABASE_URL")
        .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
        .stdout(Stdio::piped());
    if let Some(audit) = audit {
        command.env("VAUBAN_AUDIT_DATABASE_URL", audit);
    }
    let mut process = command
        .spawn()
        .expect("the vauban binary cargo built for this test runs");
    let mut stdout = BufReader::new(process.stdout.take().expect("stdout is piped"));
    let mut line = String::new();
    while !line.contains("listening on") {
        line.clear();
        assert!(
            stdout.read_line(&mut line).expect("stdout reads") > 0,
            "serve exited"
        );
    }
    let address = line
        .trim()
        .rsplit(' ')
        .next()
        .expect("an address")
        .to_owned();
    std::thread::spawn(move || std::io::copy(&mut stdout, &mut std::io::sink()));
    Serving { process, address }
}

/// The JSON body `GET path` answers.
fn json_at(serving: &Serving, path: &str) -> Value {
    let mut stream = TcpStream::connect(&serving.address).expect("serve accepts");
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        serving.address
    )
    .expect("the request is sent");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).expect("serve answers");
    let (_, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
    serde_json::from_str(body).expect("a JSON body")
}

#[test]
fn the_home_leads_to_the_waiver_register_when_policy_is_served() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(
        home["affordances"]["waivers"],
        json!({ "method": "GET", "href": "/api/waivers" })
    );
}

#[test]
fn the_home_names_no_waiver_register_when_policy_is_not_served() {
    let serving = serving(None);

    let home = json_at(&serving, "/api");

    assert_eq!(home["affordances"].get("waivers"), None);
}

#[test]
fn the_home_leads_to_what_an_administrator_settles_when_identity_is_served() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(
        home["affordances"]["invitations"],
        json!({ "method": "GET", "href": "/api/invitations" })
    );
    assert_eq!(
        home["affordances"]["principals"],
        json!({ "method": "GET", "href": "/api/principals" })
    );
    assert_eq!(
        home["affordances"]["secondFactorPolicy"],
        json!({ "method": "GET", "href": "/api/second-factor-policy" })
    );
    assert_eq!(
        home["affordances"]["serviceAccounts"],
        json!({ "method": "GET", "href": "/api/service-accounts" })
    );
    assert_eq!(
        home["affordances"]["signUpRequests"],
        json!({ "method": "GET", "href": "/api/sign-up-requests" })
    );
}

#[test]
fn the_home_names_nothing_to_administer_when_identity_is_not_served() {
    let serving = serving(None);

    let home = json_at(&serving, "/api");

    for administered in [
        "invitations",
        "principals",
        "secondFactorPolicy",
        "serviceAccounts",
        "signUpRequests",
    ] {
        assert_eq!(
            home["affordances"].get(administered),
            None,
            "{administered}"
        );
    }
}

#[test]
fn the_home_offers_the_template_a_denial_s_address_is_expanded_from() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(
        home["affordances"]["denial"],
        json!({ "method": "GET", "href": "/api/denials/{reference}" })
    );
}

#[test]
fn the_home_offers_no_denial_template_when_policy_is_not_served() {
    let serving = serving(None);

    let home = json_at(&serving, "/api");

    assert_eq!(home["affordances"].get("denial"), None);
}

#[test]
fn the_home_leads_to_the_audit_record_when_it_is_served() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(
        home["affordances"]["audit"],
        json!({ "method": "GET", "href": "/api/audit" })
    );
}

#[test]
fn the_home_names_no_audit_record_when_it_is_not_served() {
    let serving = serving(None);

    let home = json_at(&serving, "/api");

    assert_eq!(home["affordances"].get("audit"), None);
}

#[test]
fn the_home_leads_a_signed_out_visitor_to_accepting_an_invitation_when_identity_is_served() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(
        home["affordances"]["invitationAcceptances"],
        json!({ "method": "POST", "href": "/api/invitation-acceptances" })
    );
}

#[test]
fn the_home_names_no_invitation_acceptance_when_identity_is_not_served() {
    let serving = serving(None);

    let home = json_at(&serving, "/api");

    assert_eq!(home["affordances"].get("invitationAcceptances"), None);
}

#[test]
fn the_home_leads_to_the_advisory_feeds_when_intel_is_served() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(
        home["affordances"]["advisoryFeeds"],
        json!({ "method": "GET", "href": "/api/advisory-feeds" })
    );
}

#[test]
fn the_home_names_no_advisory_feeds_when_intel_is_not_served() {
    let serving = serving(None);

    let home = json_at(&serving, "/api");

    assert_eq!(home["affordances"].get("advisoryFeeds"), None);
}

#[test]
fn the_home_leads_to_where_vauban_connects_when_identity_is_served() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(
        home["affordances"]["outboundDestinations"],
        json!({ "method": "GET", "href": "/api/outbound-destinations" })
    );
}

#[test]
fn the_home_names_no_outbound_destinations_when_identity_is_not_served() {
    let serving = serving(None);

    let home = json_at(&serving, "/api");

    assert_eq!(home["affordances"].get("outboundDestinations"), None);
}

#[test]
fn the_home_leads_to_the_repositories_when_the_registry_is_served() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(
        home["affordances"]["repositories"],
        json!({ "method": "GET", "href": "/api/repositories" })
    );
}

#[test]
fn the_home_names_no_repositories_when_the_registry_is_not_served() {
    let serving = serving(None);

    let home = json_at(&serving, "/api");

    assert_eq!(home["affordances"].get("repositories"), None);
}

#[test]
fn the_home_leads_to_the_frame_when_identity_is_served() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(
        home["affordances"]["frame"],
        json!({ "method": "GET", "href": "/api/frame" })
    );
}

#[test]
fn the_home_names_no_frame_when_identity_is_not_served() {
    let serving = serving(None);

    let home = json_at(&serving, "/api");

    assert_eq!(home["affordances"].get("frame"), None);
}

#[test]
fn the_home_leads_to_getting_started_when_identity_is_served() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(
        home["affordances"]["gettingStarted"],
        json!({ "method": "GET", "href": "/api/getting-started" })
    );
}

#[test]
fn the_home_names_no_getting_started_when_identity_is_not_served() {
    let serving = serving(None);

    let home = json_at(&serving, "/api");

    assert_eq!(home["affordances"].get("gettingStarted"), None);
}

#[test]
fn the_home_leads_to_the_overview_when_identity_is_served() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(
        home["affordances"]["overview"],
        json!({ "method": "GET", "href": "/api/overview" })
    );
}

#[test]
fn the_home_names_no_overview_when_identity_is_not_served() {
    let serving = serving(None);

    let home = json_at(&serving, "/api");

    assert_eq!(home["affordances"].get("overview"), None);
}
