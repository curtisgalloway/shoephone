// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The in-process daemon harness shared by the integration tests. Each test
//! crate uses a different subset, hence the `dead_code` allowance.
#![allow(dead_code)]

pub mod softkey;
mod target;

pub use target::*;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use shoephone::ca::{UserCa, UserCaFiles as _};
use shoephone::client::Client;
use shoephone::config::{Config, PolicyConfig, ProjectConfig, RunnerConfig};
use shoephone::notify::NotifyConfig;
use shoephone::runner_auth;
use ssh_key::rand_core::OsRng;
use ssh_key::{Algorithm, PrivateKey};

pub fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("shoephone-loop-{}-{name}", std::process::id()));
    forget_instance(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub async fn start(dir: &Path) -> (Client, Running) {
    let ca_key = dir.join("user_ca");
    UserCa::generate("test CA")
        .unwrap()
        .write_openssh_file(&ca_key)
        .unwrap();
    start_at(dir, &ca_key).await
}

/// Start a daemon against a state directory (and CA) an earlier daemon in
/// this test already used, the way a restart does: neither is regenerated.
/// Used to check that ids and serials survive a restart.
pub async fn start_reusing(dir: &Path) -> (Client, Running) {
    start_at(dir, &dir.join("user_ca")).await
}

pub async fn start_at(dir: &Path, ca_key: &Path) -> (Client, Running) {
    start_with(dir, ca_key, None).await
}

pub async fn start_with(
    dir: &Path,
    ca_key: &Path,
    notify: Option<NotifyConfig>,
) -> (Client, Running) {
    start_full(dir, ca_key, notify, &[]).await
}

/// Like [`start`], with Terraform projects configured as `(project, runner)`.
pub async fn start_projects(dir: &Path, projects: &[(&str, &str)]) -> (Client, Running) {
    let ca_key = dir.join("user_ca");
    UserCa::generate("test CA")
        .unwrap()
        .write_openssh_file(&ca_key)
        .unwrap();
    start_full(dir, &ca_key, None, projects).await
}

pub async fn start_full(
    dir: &Path,
    ca_key: &Path,
    notify: Option<NotifyConfig>,
    projects: &[(&str, &str)],
) -> (Client, Running) {
    start_everything(dir, ca_key, notify, projects, &[]).await
}

/// A fresh runner signing key. Generated per test run, never committed.
pub fn runner_key() -> PrivateKey {
    PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap()
}

/// Like [`start_projects`], with the named runners' public keys configured.
pub async fn start_runners(
    dir: &Path,
    projects: &[(&str, &str)],
    runners: &[(&str, &PrivateKey)],
) -> (Client, Running) {
    let ca_key = dir.join("user_ca");
    UserCa::generate("test CA")
        .unwrap()
        .write_openssh_file(&ca_key)
        .unwrap();
    start_everything(dir, &ca_key, None, projects, runners).await
}

/// The job a trust record written by hand is credited to: far from the ids
/// a test's own jobs get, so that its ledger line ends none of them.
pub const SEEDED_JOB: u64 = 1_000_000;

/// The ledger line that stands behind a trust record a test writes by hand,
/// without which a daemon drops the record when it starts.
pub fn ledger_trust(dir: &Path, project: &str, job: u64) {
    let entry = serde_json::json!({ "at": 1, "kind": "trusted", "host": project, "id": job });
    let entry = serde_json::from_value(entry).unwrap();
    store(dir).append_ledger(&[entry]).unwrap();
}

/// [`start_runners`] with [`start_remembering`]: for a test that breaks the
/// disk under the daemon. A daemon started then would, on purpose, start
/// with nothing open or not start at all, and one already running keeps in
/// memory what it could not write, such as that the ledger has failed.
pub async fn start_broken_disk(
    dir: &Path,
    projects: &[(&str, &str)],
    runners: &[(&str, &PrivateKey)],
) -> (Client, Running) {
    let ca_key = dir.join("user_ca");
    UserCa::generate("test CA")
        .unwrap()
        .write_openssh_file(&ca_key)
        .unwrap();
    start_remembering(test_config(dir, &ca_key, None, projects, runners)).await
}

/// What a runner request came back with.
pub struct RunnerReply {
    pub http: u16,
    pub body: Vec<u8>,
}

impl RunnerReply {
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("not JSON ({e}): {}", String::from_utf8_lossy(&self.body)))
    }

    pub fn code(&self) -> String {
        self.json()["code"].as_str().unwrap_or_default().to_owned()
    }
}

static NONCE: AtomicU64 = AtomicU64::new(1);

/// One signed runner request, sent the way a runner sends it.
pub fn runner_call(
    base: &str,
    key: &PrivateKey,
    runner: &str,
    method: &str,
    path: &str,
    body: &[u8],
    job: Option<u64>,
) -> RunnerReply {
    runner_call_ahead(0, base, key, runner, method, path, body, job)
}

/// [`runner_call`] to a daemon whose clock a test has moved `ahead` seconds.
#[allow(clippy::too_many_arguments)]
pub fn runner_call_ahead(
    ahead: u64,
    base: &str,
    key: &PrivateKey,
    runner: &str,
    method: &str,
    path: &str,
    body: &[u8],
    job: Option<u64>,
) -> RunnerReply {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + ahead;
    let nonce = format!(
        "n{}-{}",
        std::process::id(),
        NONCE.fetch_add(1, Ordering::SeqCst)
    );
    let msg = runner_auth::canonical(method, path, body, job, ts, &nonce);
    let sig = runner_auth::sign(key, &msg).unwrap();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let url = format!("{base}{path}");
    let headers = [
        (runner_auth::RUNNER_HEADER, runner.to_owned()),
        (runner_auth::SIGNATURE_HEADER, sig),
        ("shoephone-runner-timestamp", ts.to_string()),
        ("shoephone-runner-nonce", nonce),
    ];
    let resp = if method == "GET" {
        let mut req = agent.get(&url);
        for (k, v) in &headers {
            req = req.header(*k, v);
        }
        req.call().unwrap()
    } else {
        let mut req = agent.post(&url);
        for (k, v) in &headers {
            req = req.header(*k, v);
        }
        req.send(body).unwrap()
    };
    let http = resp.status().as_u16();
    let body = resp.into_body().read_to_vec().unwrap();
    RunnerReply { http, body }
}

/// POST a JSON body as a runner. `job` is the id the body names, if any.
pub fn runner_post(
    base: &str,
    key: &PrivateKey,
    runner: &str,
    path: &str,
    body: &serde_json::Value,
    job: Option<u64>,
) -> RunnerReply {
    let bytes = serde_json::to_vec(body).unwrap();
    runner_call(base, key, runner, "POST", path, &bytes, job)
}

pub async fn start_everything(
    dir: &Path,
    ca_key: &Path,
    notify: Option<NotifyConfig>,
    projects: &[(&str, &str)],
    runners: &[(&str, &PrivateKey)],
) -> (Client, Running) {
    start_config(test_config(dir, ca_key, notify, projects, runners)).await
}

/// The configuration [`start_everything`] starts a daemon with. A test that
/// needs more (recipes, a policy) changes the result and calls
/// [`start_config`].
pub fn test_config(
    dir: &Path,
    ca_key: &Path,
    notify: Option<NotifyConfig>,
    projects: &[(&str, &str)],
    runners: &[(&str, &PrivateKey)],
) -> Config {
    let mut principals = BTreeMap::new();
    principals.insert("web01".to_owned(), "agent-admin:web01".to_owned());
    Config {
        listen: "127.0.0.1:0".into(),
        state_dir: dir.to_path_buf(),
        ca_key: ca_key.to_path_buf(),
        rp_id: "localhost".into(),
        rp_origin: "http://localhost".into(),
        rp_name: "test".into(),
        principals,
        policy: PolicyConfig::default(),
        notify,
        allow_synced_credentials: false,
        apns: None,
        access: None,
        callers: None,
        runners: runners
            .iter()
            .map(|(n, k)| {
                (
                    (*n).to_owned(),
                    RunnerConfig {
                        public_key: k.public_key().to_openssh().unwrap(),
                    },
                )
            })
            .collect(),
        projects: projects
            .iter()
            .map(|(p, r)| {
                (
                    (*p).to_owned(),
                    ProjectConfig {
                        runner: (*r).to_owned(),
                    },
                )
            })
            .collect(),
        attest: Default::default(),
        recipes: Default::default(),
    }
}

/// [`start_config`] for a daemon that has already handed out every id below
/// 10,000, so that a test can plant in a runner's journal the id of a job the
/// daemon no longer holds. No other id can be reported to it.
pub async fn start_with_ids_handed_out(config: Config) -> (Client, Running) {
    let dir = config.state_dir.clone();
    // Started first: the Worker's storage is reached through a daemon.
    let _first = start_config(config.clone()).await;
    store(&dir).save_next_id(10_000).unwrap();
    start_config(config).await
}

/// Start a daemon with exactly `config`, on a port of its own. With
/// `SHOEPHONE_TEST_RESTART=1` it is [`start_forgetful`] instead.
pub async fn start_config(config: Config) -> (Client, Running) {
    if std::env::var_os("SHOEPHONE_TEST_RESTART").is_some_and(|v| v == "1") {
        return start_forgetful(config).await;
    }
    start_remembering(config).await
}

/// One daemon for the whole test, whatever `SHOEPHONE_TEST_RESTART` says.
/// Only for a test about something a daemon holds in memory on purpose,
/// which says which where it calls this.
pub async fn start_remembering(config: Config) -> (Client, Running) {
    if on_worker() {
        return start_instance(config, false).await;
    }
    let daemon = Arc::new(shoephone::native::daemon(config).unwrap());
    let app = daemon.clone().router();
    (Client::new(&serve(app).await), Running::here(daemon))
}

/// A daemon that remembers nothing between requests: each one is served by a
/// daemon built fresh from the state directory, as if the process had been
/// stopped and started in between. Requests take turns, since two daemons
/// must not share a directory at once. The handle returned is the one built
/// at the start, for its configuration.
pub async fn start_forgetful(config: Config) -> (Client, Running) {
    if on_worker() {
        return start_instance(config, true).await;
    }
    let first = Arc::new(shoephone::native::daemon(config.clone()).unwrap());
    let turn = Arc::new(tokio::sync::Mutex::new(()));
    let app = axum::Router::new().fallback(move |request: axum::extract::Request| {
        let (config, turn) = (config.clone(), turn.clone());
        async move {
            let _turn = turn.lock().await;
            let daemon = Arc::new(shoephone::native::daemon(config).unwrap());
            tower::ServiceExt::oneshot(daemon.router(), request).await
        }
    });
    (Client::new(&serve(app).await), Running::here(first))
}

/// Serve `app` on a port of its own and return its base URL.
async fn serve(app: axum::Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

/// A stand-in ntfy topic: answers every POST with 200 and a closed
/// connection, and sends each body down the channel.
pub fn fake_topic() -> (String, std::sync::mpsc::Receiver<String>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/shoephone", listener.local_addr().unwrap());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for sock in listener.incoming() {
            let mut sock = sock.unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 1024];
            let body = loop {
                let n = sock.read(&mut buf).unwrap();
                raw.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&raw);
                let Some(head_end) = text.find("\r\n\r\n") else {
                    continue;
                };
                let len = text[..head_end]
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length: ")
                            .and_then(|v| v.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                if raw.len() >= head_end + 4 + len {
                    break text[head_end + 4..].to_string();
                }
            };
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .unwrap();
            if tx.send(body).is_err() {
                return;
            }
        }
    });
    (url, rx)
}

pub async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}
