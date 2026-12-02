//! The optional breach check: only a five-character prefix of the password's SHA-1 leaves, the
//! answer is padded, and a corpus that is down or slow decides nothing (VADR-030).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::routing::get;
use vauban_identity::application::BreachedPasswords;
use vauban_identity::domain::Password;
use vauban_identity::infrastructure::breached_passwords::PwnedPasswordsRange;

#[derive(Default)]
struct Asked {
    paths: Vec<String>,
    padding: Vec<Option<String>>,
}

/// A corpus on a local port answering `lines` for every prefix, after `delay`.
async fn corpus(lines: &'static str, delay: Duration) -> (String, Arc<Mutex<Asked>>) {
    let asked = Arc::new(Mutex::new(Asked::default()));
    let app = Router::new()
        .route(
            "/range/{prefix}",
            get(
                move |State(asked): State<Arc<Mutex<Asked>>>,
                      Path(prefix): Path<String>,
                      headers: HeaderMap| async move {
                    {
                        let mut asked = asked.lock().unwrap();
                        asked.paths.push(prefix);
                        asked.padding.push(
                            headers
                                .get("add-padding")
                                .map(|value| value.to_str().unwrap().to_owned()),
                        );
                    }
                    tokio::time::sleep(delay).await;
                    lines
                },
            ),
        )
        .with_state(asked.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, asked)
}

fn password(text: &str) -> Password {
    Password::new(text.to_owned())
}

fn prefix_and_suffix(text: &str) -> (String, String) {
    use sha1::{Digest, Sha1};
    let hex: String = Sha1::digest(text.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect();
    (hex[..5].to_owned(), hex[5..].to_owned())
}

#[tokio::test]
async fn a_password_in_the_corpus_is_breached() {
    let (_, suffix) = prefix_and_suffix("violet tractor mumbles quietly");
    let lines: &'static str =
        Box::leak(format!("0000000000000000000000000000000000A:3\r\n{suffix}:42").into_boxed_str());
    let (url, _) = corpus(lines, Duration::ZERO).await;

    let verdict = PwnedPasswordsRange::new(&url)
        .is_breached(&password("violet tractor mumbles quietly"))
        .await;

    assert_eq!(verdict, Some(true));
}

#[tokio::test]
async fn a_password_absent_from_the_corpus_is_not_breached() {
    let (url, _) = corpus("0000000000000000000000000000000000A:3", Duration::ZERO).await;

    let verdict = PwnedPasswordsRange::new(&url)
        .is_breached(&password("violet tractor mumbles quietly"))
        .await;

    assert_eq!(verdict, Some(false));
}

#[tokio::test]
async fn a_padding_entry_never_counts_as_a_breach() {
    let (_, suffix) = prefix_and_suffix("violet tractor mumbles quietly");
    let lines: &'static str = Box::leak(format!("{suffix}:0").into_boxed_str());
    let (url, _) = corpus(lines, Duration::ZERO).await;

    let verdict = PwnedPasswordsRange::new(&url)
        .is_breached(&password("violet tractor mumbles quietly"))
        .await;

    assert_eq!(verdict, Some(false));
}

#[tokio::test]
async fn only_five_characters_of_the_hash_leave_and_padding_is_asked_for() {
    let (prefix, _) = prefix_and_suffix("violet tractor mumbles quietly");
    let (url, asked) = corpus("", Duration::ZERO).await;

    PwnedPasswordsRange::new(&url)
        .is_breached(&password("violet tractor mumbles quietly"))
        .await;

    let asked = asked.lock().unwrap();
    assert_eq!(asked.paths, [prefix]);
    assert_eq!(asked.padding, [Some("true".to_owned())]);
}

#[tokio::test]
async fn an_unreachable_corpus_decides_nothing() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);

    let verdict = PwnedPasswordsRange::new(&url)
        .is_breached(&password("violet tractor mumbles quietly"))
        .await;

    assert_eq!(verdict, None);
}

#[tokio::test]
async fn a_corpus_slower_than_two_seconds_decides_nothing() {
    let (url, _) = corpus("", Duration::from_secs(3)).await;

    let verdict = PwnedPasswordsRange::new(&url)
        .is_breached(&password("violet tractor mumbles quietly"))
        .await;

    assert_eq!(verdict, None);
}
