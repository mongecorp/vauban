//! A draft policy previewed across everything the generated corpus holds, judged by `work` a page
//! at a time: its first count comes within the interactive budget, and its last within the budget
//! of judging the whole corpus again.

use std::process::{Child, Command};
use std::time::{Duration, Instant};

use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;
use vauban_identity::application::{Grants, LocalAuthorisation};
use vauban_identity::domain::Grant;
use vauban_identity::infrastructure::postgres::PostgresGrants;
use vauban_identity_contract::{Action, Caller, PrincipalId, Resource};
use vauban_intel::infrastructure::postgres::PostgresAdvisorySets;
use vauban_policy::application::port::{Policies, PolicyPreviews, PreviewDraft};
use vauban_policy::application::{DraftPreview, PreviewProgress};
use vauban_policy::domain::{AuthoredRule, Policy, Rule, Severity};
use vauban_policy::infrastructure::postgres::{PostgresPolicies, PostgresPolicyPreviews};

use crate::corpus::generated;

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const MIGRATION: &str = "postgres://vauban_migration:migration_pw@localhost:5432/vauban";
const FIRST_COUNT_BUDGET: Duration = Duration::from_secs(2);
const COMPLETE_BUDGET: Duration = Duration::from_secs(15 * 60);

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = Command::new("kill")
            .args(["-TERM", &self.0.id().to_string()])
            .status();
        let _ = self.0.wait();
    }
}

fn setting(variable: &str, default: &str) -> String {
    std::env::var(variable).unwrap_or_else(|_| default.to_owned())
}

async fn connected(url: String) -> PgPool {
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// Someone granted setting the install's policy.
async fn a_policy_setter(app: &PgPool) -> Caller {
    let principal = PrincipalId::from_uuid(Uuid::now_v7());
    let grant = Grant::new(principal, Action::SetPolicy, Resource::install())
        .expect("setting the install's policy can be granted");
    PostgresGrants::new(app.clone())
        .give(&grant)
        .await
        .expect("the grant is kept");
    Caller::unscoped(principal)
}

/// The policy in force with one more rule, refusing any finding of high severity or worse.
async fn a_draft(app: &PgPool) -> String {
    let (_, in_force) = PostgresPolicies::new(app.clone())
        .current()
        .await
        .expect("the policy in force is readable");
    let mut rules = in_force.rules().to_vec();
    rules.push(AuthoredRule {
        id: format!("no-high-{}", Uuid::now_v7().simple()),
        author: "alice".to_owned(),
        modified_at: OffsetDateTime::now_utc(),
        disabled_for: vec![],
        rule: Rule::SeverityThreshold {
            minimum: Severity::High,
        },
    });
    Policy::new(rules)
        .expect("the new rule's identifier is its own")
        .to_text()
}

fn draft_preview(app: &PgPool) -> impl PreviewDraft + use<> {
    DraftPreview {
        authorisation: LocalAuthorisation::new(PostgresGrants::new(app.clone())),
        advisory_sets: PostgresAdvisorySets::new(app.clone()),
        policies: PostgresPolicies::new(app.clone()),
        previews: PostgresPolicyPreviews::new(app.clone()),
    }
}

/// How long until the preview `id`, judged by `work`, has counted something, and until it is
/// complete; both stop at `budget`.
async fn counted(
    app: &PgPool,
    id: Uuid,
    budget: Duration,
) -> (Duration, Duration, PreviewProgress) {
    let previews = PostgresPolicyPreviews::new(app.clone());
    let started = Instant::now();
    let mut first = None;
    loop {
        let preview = previews
            .find(id)
            .await
            .expect("the previews are readable")
            .expect("the preview is kept");
        if preview.counted.judged > 0 {
            first.get_or_insert(started.elapsed());
        }
        if preview.is_complete || started.elapsed() > budget {
            return (first.unwrap_or(budget), started.elapsed(), preview);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn a_draft_s_preview_counts_at_once_and_completes_across_the_corpus_within_its_budgets() {
    let migration = connected(setting("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION)).await;
    generated(&migration).await;
    let app = connected(setting("DATABASE_URL", APP)).await;
    let _work = Running(
        Command::new(env!("CARGO_BIN_EXE_vauban"))
            .arg("work")
            .env("VAUBAN_LISTEN", "127.0.0.1:0")
            .env("DATABASE_URL", setting("DATABASE_URL", APP))
            .spawn()
            .expect("vauban work starts"),
    );
    let (caller, draft) = (a_policy_setter(&app).await, a_draft(&app).await);

    let started = draft_preview(&app)
        .start(&caller, &draft, OffsetDateTime::now_utc())
        .await
        .expect("the draft is previewed");
    let (first, complete, previewed) = counted(&app, started.preview.id, COMPLETE_BUDGET).await;

    eprintln!(
        "previewed a draft over {} held artefacts ({} refused): first count in {first:?}, \
         complete in {complete:?}",
        previewed.counted.judged, previewed.counted.refused
    );
    assert!(first < FIRST_COUNT_BUDGET, "the first count took {first:?}");
    assert!(
        previewed.is_complete && complete < COMPLETE_BUDGET,
        "the preview took {complete:?}"
    );
}
