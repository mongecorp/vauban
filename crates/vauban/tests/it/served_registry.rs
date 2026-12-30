//! `serve` and `work` on a database of the spec's own, and a client of the registry they answer.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread::JoinHandle;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use vauban_identity::application::{Grants, Holder, declare_repository_grants};
use vauban_identity::domain::Grant;
use vauban_identity::infrastructure::postgres::PostgresGrants;
use vauban_identity::infrastructure::registry_token::SigningKeys;
use vauban_identity_contract::{Action, PrincipalId, Resource};

use crate::own_database::OwnDatabase;
use crate::shown_on_failure::shown_on_failure;

const SIGNING_KEYS: &str = "served=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

/// A process of Vauban's, stopped with the spec.
struct Running {
    process: Child,
    address: String,
    printed: Option<JoinHandle<String>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = asked_to_stop(&self.process);
        let _ = self.process.wait();
    }
}

/// Asks `process` to stop as the kubelet does, so it writes down what it held before it exits.
fn asked_to_stop(process: &Child) -> std::io::Result<ExitStatus> {
    Command::new("kill")
        .args(["-TERM", &process.id().to_string()])
        .status()
}

fn running(mut command: Command) -> Running {
    let mut process = command
        .args(["--listen", "127.0.0.1:0"])
        .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
        .stdout(Stdio::piped())
        .stderr(shown_on_failure())
        .spawn()
        .expect("the vauban binary cargo built for this test runs");
    let (address, mut stdout) = crate::announced::announced(&mut process);
    let printed = std::thread::spawn(move || {
        let mut printed = Vec::new();
        stdout.read_to_end(&mut printed).expect("stdout reads");
        String::from_utf8_lossy(&printed).into_owned()
    });
    Running {
        process,
        address,
        printed: Some(printed),
    }
}

/// What an answer says: its status and its body.
pub struct Answer {
    pub status: u16,
    pub head: String,
    pub body: String,
}

impl Answer {
    /// The value of the header `name`, in lowercase; empty when it is not sent.
    pub fn header(&self, name: &str) -> &str {
        self.head
            .lines()
            .filter_map(|line| line.split_once(": "))
            .find_map(|(sent, value)| (sent == name).then_some(value))
            .unwrap_or_default()
    }

    pub fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).expect("a JSON body")
    }
}

/// How long a pull waits for its verdict: longer than a loaded machine takes to judge one.
const PATIENT_JUDGING_MS: &str = "30000";

/// The registry as one principal meets it, who may do anything in its repositories.
pub struct ServedRegistry {
    serve: Running,
    _work: Running,
    bearer: String,
    session: String,
    pub database: OwnDatabase,
}

impl ServedRegistry {
    pub async fn holding(repositories: &[&str]) -> Self {
        Self::working_as(repositories, |_| {}).await
    }

    /// The same, `work` verifying signatures by the trusted root at `trusted_root`.
    pub async fn trusting(repositories: &[&str], trusted_root: &Path) -> Self {
        Self::working_as(repositories, |work| {
            work.env("VAUBAN_TRUSTED_ROOT", trusted_root);
        })
        .await
    }

    async fn working_as(repositories: &[&str], configured: impl FnOnce(&mut Command)) -> Self {
        let database = OwnDatabase::migrated().await;
        let (bearer, session) = holder_of(&database, repositories).await;
        let mut serve = database.vauban("serve");
        serve
            .env("VAUBAN_OCI_ENABLED", "true")
            .env("VAUBAN_PULL_JUDGING_TIMEOUT_MS", PATIENT_JUDGING_MS)
            .env("VAUBAN_TOKEN_SIGNING_KEYS", SIGNING_KEYS)
            .env_remove("VAUBAN_REPOSITORIES");
        let mut work = database.vauban("work");
        configured(&mut work);
        Self {
            serve: running(serve),
            _work: running(work),
            bearer,
            session,
            database,
        }
    }

    pub fn asks(&self, method: &str, path: &str, media_type: &str, body: &[u8]) -> Answer {
        let credential = format!("Authorization: Bearer {}", self.bearer);
        self.asks_with(&credential, method, path, media_type, body)
    }

    /// A `GET` of `path` by nobody in particular.
    pub fn reads_anonymously(&self, path: &str) -> Answer {
        self.asks_with("Accept: */*", "GET", path, "application/json", b"")
    }

    /// A `GET` of `path` as Cargo asks it, which sends its token alone.
    pub fn reads_as_cargo(&self, path: &str) -> Answer {
        let credential = format!("Authorization: {}", self.bearer);
        self.asks_with(&credential, "GET", path, "application/json", b"")
    }

    /// A `GET` of `path` by nobody in particular, sending `header` too.
    pub fn reads_sending(&self, header: &str, path: &str) -> Answer {
        self.asks_with(header, "GET", path, "application/json", b"")
    }

    /// A `GET` of `path` as the holder signed in to the web interface asks it.
    pub fn reads_signed_in(&self, path: &str) -> Answer {
        let credential = format!("Cookie: __Host-vauban_session={}", self.session);
        self.asks_with(&credential, "GET", path, "application/json", b"")
    }

    /// A change the holder makes from the web interface's own pages.
    pub fn changes_signed_in(&self, method: &str, path: &str) -> Answer {
        let credential = format!(
            "Cookie: __Host-vauban_session={}\r\nSec-Fetch-Site: same-origin",
            self.session
        );
        self.asks_with(&credential, method, path, "application/json", b"")
    }

    /// Lets the holder do `action` wherever it can be granted.
    pub async fn lets_its_holder(&self, action: Action) {
        let pool = self.database.pool().await;
        let holder = sqlx::query_scalar("SELECT id FROM principal WHERE name = 'holder'")
            .fetch_one(&pool)
            .await
            .expect("the holder is kept");
        let repositories: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM repository")
            .fetch_all(&pool)
            .await
            .expect("the repositories are readable");
        let resources = repositories.into_iter().map(Resource::repository);
        let grants = PostgresGrants::new(pool);
        for grant in resources
            .chain([Resource::install()])
            .filter_map(|on| Grant::new(PrincipalId::from_uuid(holder), action, on).ok())
        {
            grants.give(&grant).await.expect("the grant is kept");
        }
    }

    /// A `GET` of `path` whose answer is left for the spec to read.
    #[allow(dead_code, reason = "each test binary uses part of the module")]
    pub fn starts_reading(&self, path: &str) -> TcpStream {
        let mut stream = TcpStream::connect(&self.serve.address).expect("serve accepts");
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            self.serve.address, self.bearer
        )
        .expect("the request is sent");
        stream
    }

    fn asks_with(
        &self,
        credential: &str,
        method: &str,
        path: &str,
        media_type: &str,
        body: &[u8],
    ) -> Answer {
        let mut stream = TcpStream::connect(&self.serve.address).expect("serve accepts");
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: {}\r\n{credential}\r\nContent-Type: {media_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.serve.address,
            body.len()
        )
        .and_then(|()| stream.write_all(body))
        .expect("the request is sent");
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).expect("serve answers");
        let answer = String::from_utf8_lossy(&answer);
        let (head, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
        let status = head.split(' ').nth(1).expect("a status line");
        Answer {
            status: status.parse().expect("a status"),
            head: head.to_owned(),
            body: body.to_owned(),
        }
    }

    /// The most memory `serve` has held so far, in bytes.
    #[allow(dead_code, reason = "each test binary uses part of the module")]
    pub fn peak_memory(&self) -> u64 {
        let status = std::fs::read_to_string(format!("/proc/{}/status", self.serve.process.id()))
            .expect("serve is running");
        let peak = status
            .lines()
            .find_map(|line| line.strip_prefix("VmHWM:"))
            .and_then(|peak| peak.trim().strip_suffix(" kB"))
            .expect("the kernel says how much");
        peak.parse::<u64>().expect("a number of KiB") * 1024
    }

    /// Stops `serve` as the kubelet does, once it has written down what it held, and answers what
    /// it logged.
    pub fn stops_serving(&mut self) -> String {
        let asked = asked_to_stop(&self.serve.process);
        assert!(asked.expect("kill runs").success());
        self.serve.process.wait().expect("serve exits");
        let printed = self.serve.printed.take().expect("serve stops once");
        printed.join().expect("stdout is read to its end")
    }

    /// Uploads `content` into `repository`, and answers its digest.
    pub fn uploads(&self, repository: &str, content: &[u8]) -> String {
        let digest = digest_of(content);
        let path = format!("/v2/{repository}/blobs/uploads/?digest={digest}");
        let answer = self.asks("POST", &path, "application/octet-stream", content);
        assert_eq!(answer.status, 201, "{}", answer.body);
        digest
    }

    /// Pushes a manifest into `repository` by its digest, which it answers.
    pub fn pushes(&self, repository: &str, media_type: &str, manifest: &str) -> String {
        let digest = digest_of(manifest.as_bytes());
        let path = format!("/v2/{repository}/manifests/{digest}");
        let answer = self.asks("PUT", &path, media_type, manifest.as_bytes());
        assert_eq!(answer.status, 201, "{}", answer.body);
        digest
    }
}

fn digest_of(content: &[u8]) -> String {
    let hash = Sha256::digest(content);
    let hex: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("sha256:{hex}")
}

/// The bearer token and the web session of a principal who may do anything in `repositories`,
/// kept for the spec.
async fn holder_of(database: &OwnDatabase, repositories: &[&str]) -> (String, String) {
    let pool = database.pool().await;
    let (principal, token) = (Uuid::now_v7(), Uuid::now_v7());
    sqlx::query("INSERT INTO principal (id, name) VALUES ($1, 'holder')")
        .bind(principal)
        .execute(&pool)
        .await
        .expect("a principal is insertable");
    sqlx::query(
        "INSERT INTO token (id, owner_id, name, kind, secret_hash, expires_at)
         VALUES ($1, $2, 'served', 'personal', $3, now() + interval '1 hour')",
    )
    .bind(token)
    .bind(principal)
    .bind(token.as_bytes().to_vec())
    .execute(&pool)
    .await
    .expect("a token is insertable");
    let session = [7; 32];
    sqlx::query(
        "INSERT INTO session (identifier_hash, principal_id, second_step_at) VALUES ($1, $2, now())",
    )
    .bind(Sha256::digest(session).to_vec())
    .bind(principal)
    .execute(&pool)
    .await
    .expect("a session is insertable");
    for name in repositories {
        let repository = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO repository (id, name, kind, ecosystem, is_immutable)
             VALUES ($1, $2, 'local', 'oci', false)",
        )
        .bind(repository)
        .bind(name)
        .execute(&pool)
        .await
        .expect("a repository is insertable");
        let grants = [Action::Read, Action::Write, Action::Promote]
            .map(|action| (action, Holder::Named("holder".to_owned())));
        declare_repository_grants(
            &PostgresGrants::new(pool.clone()),
            Resource::repository(repository),
            &grants,
        )
        .await
        .expect("the grants are declared");
    }
    let keys: SigningKeys = SIGNING_KEYS.parse().expect("signing keys");
    (
        keys.issue(PrincipalId::from_uuid(principal), Some(token)),
        URL_SAFE_NO_PAD.encode(session),
    )
}
