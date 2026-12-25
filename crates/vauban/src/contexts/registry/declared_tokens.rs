//! What applying the tokens service accounts take from a Secret says, never a token itself.

use std::path::Path;
use std::time::SystemTime;

use sqlx::PgPool;
use time::OffsetDateTime;
use time::macros::format_description;
use vauban_identity::application::{
    FormerToken, LocalAuthorisation, NotTaken, Taken, TakenToken, take_declared_tokens,
};
use vauban_identity::domain::{AccessDeclaration, DeclaredToken};
use vauban_identity::infrastructure::audit::PostgresAudit;
use vauban_identity::infrastructure::mounted_pull_secrets::MountedPullSecrets;
use vauban_identity::infrastructure::postgres::{PostgresDeclaredTokens, PostgresGrants};

/// The Secrets mounted in `folder`, refused where `access` names one and no folder is set.
pub fn mounted_secrets(
    access: &AccessDeclaration,
    folder: Option<&Path>,
) -> Result<MountedPullSecrets, Box<dyn std::error::Error>> {
    match (folder, access.tokens().first()) {
        (None, Some(first)) => Err(format!(
            "service account `{}` takes its token from the Secret `{}`, and VAUBAN_PULL_SECRETS does \
             not say where Secrets are mounted; nothing applied",
            first.account, first.secret
        )
        .into()),
        (folder, _) => Ok(MountedPullSecrets {
            folder: folder.unwrap_or(Path::new("")).to_owned(),
        }),
    }
}

/// Has the accounts `access` lists take their tokens from `secrets`, and answers a sentence for each
/// that took none.
pub async fn take_tokens(
    pool: &PgPool,
    audit: &PostgresAudit,
    access: &AccessDeclaration,
    secrets: &MountedPullSecrets,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let Some(accounts) = access.service_accounts() else {
        return Ok(Vec::new());
    };
    let tokens = PostgresDeclaredTokens::new(pool.clone());
    let authorisation = LocalAuthorisation::new(PostgresGrants::new(pool.clone()));
    let applied = take_declared_tokens(
        secrets,
        &tokens,
        &authorisation,
        audit,
        accounts,
        access.tokens(),
    )
    .await?;
    for (declared, taken) in &applied.taken {
        say_taken(declared, taken);
    }
    for former in &applied.let_go {
        println!(
            "vauban: service account `{}` declares no token any more",
            former.account
        );
        say_former(former);
    }
    let not_taken = applied.not_taken.iter();
    Ok(not_taken
        .map(|(declared, why)| refusal(declared, why))
        .collect())
}

fn say_taken(declared: &DeclaredToken, taken: &TakenToken) {
    let DeclaredToken { account, secret } = declared;
    let ends = instant(taken.ends_at);
    println!(
        "vauban: service account `{account}` takes its token from the Secret `{secret}`; it ends on \
         {ends}"
    );
    if taken.how == Taken::TakenOver {
        println!(
            "vauban: that token was issued to `{account}` in Settings: it keeps its scope and its end"
        );
    }
    if let Some(former) = &taken.replaced {
        say_former(former);
    }
}

fn say_former(former: &FormerToken) {
    println!(
        "vauban: the former token of `{}` is accepted until {}; revoke it in Settings to end it now, \
         as you must a token somebody else may know",
        former.account,
        instant(former.accepted_until)
    );
}

fn refusal(declared: &DeclaredToken, why: &NotTaken) -> String {
    let DeclaredToken { account, secret } = declared;
    let why = match why {
        NotTaken::SecretMissing => "is missing or empty: create it".to_owned(),
        NotTaken::SecretUnreadable(error) => format!("cannot be read ({error})"),
        NotTaken::NoToken(why) => why.to_string(),
        NotTaken::Shared(other) => {
            format!("holds the same token as the Secret of `{other}`: give each its own")
        }
        NotTaken::HeldByAnother => {
            "holds a token another principal has: put a new one there".to_owned()
        }
        NotTaken::Revoked => "holds a token that was revoked: put a new one there".to_owned(),
        NotTaken::Ended => "holds a token that has ended: put a new one there".to_owned(),
    };
    format!(
        "the Secret `{secret}`, which service account `{account}` takes its token from, {why}. \
         Then apply again: the rest is applied, and the tokens the account has are left as they are"
    )
}

fn instant(at: SystemTime) -> String {
    let format = format_description!("[year]-[month]-[day] [hour]:[minute] UTC");
    OffsetDateTime::from(at)
        .format(&format)
        .expect("a date and a time are written")
}
