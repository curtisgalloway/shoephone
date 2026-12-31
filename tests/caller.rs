// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The programs' side of sign-in: `shoephone keygen`, the CLI and the
//! runner signing what they send, and what a person is told when the daemon
//! will not take it.

mod common;

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use serde_json::{Value, json};
use shoephone::api::{ApproverState, AttestBody, AttestField, RequestBody, TrustBody};
use shoephone::ca::UserCaFiles as _;
use shoephone::client::Client;
use shoephone::config::{AttestServiceConfig, CallerConfig, Config};
use shoephone::file_storage::FileStorage;
use shoephone::host::{Host, Instant, Secrets, SystemTime};
use shoephone::notify::PushRequest;
use shoephone::runner::client::RunnerClient;
use shoephone::server::Daemon;
use ssh_key::PrivateKey;

use common::*;

/// A directory holding one machine's CLI configuration and state.
struct Machine {
    dir: PathBuf,
}

impl Machine {
    fn new(name: &str) -> Self {
        Self {
            dir: scratch(&format!("caller-{name}")),
        }
    }

    fn key_file(&self) -> PathBuf {
        self.dir.join("state/shoephone/caller_ed25519")
    }

    /// Point the CLI at `daemon`, signing as `caller`.
    fn configure(&self, daemon: &str, caller: Option<&str>) {
        let dir = self.dir.join("config/shoephone");
        std::fs::create_dir_all(&dir).unwrap();
        let mut text = format!("daemon = \"{daemon}\"\nagent = false\n");
        if let Some(name) = caller {
            text.push_str(&format!("caller = \"{name}\"\n"));
        }
        std::fs::write(dir.join("config.toml"), text).unwrap();
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_shoephone"))
            .args(args)
            .current_dir(&self.dir)
            .env("NO_COLOR", "1")
            .env("XDG_CONFIG_HOME", self.dir.join("config"))
            .env("XDG_STATE_HOME", self.dir.join("state"))
            .env_remove("SHOEPHONE_STATE_DIR")
            .env_remove("SHOEPHONE_DAEMON")
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    /// Make this machine's key, and return the public half.
    fn keygen(&self, name: &str) -> String {
        let out = self.run(&["--json", "keygen", "--name", name]);
        assert!(out.status.success(), "{}", err(&out));
        let reply: Value = serde_json::from_slice(&out.stdout).unwrap();
        reply["result"]["public_key"].as_str().unwrap().to_owned()
    }

    fn key(&self) -> PrivateKey {
        PrivateKey::read_openssh_file(&self.key_file()).unwrap()
    }
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// A daemon's configuration with `callers`, or with no `[callers]` table.
fn config(dir: &Path, callers: Option<&[(&str, &str)]>, r1: &PrivateKey) -> Config {
    let ca_key = dir.join("user_ca");
    shoephone::ca::UserCa::generate("test CA")
        .unwrap()
        .write_openssh_file(&ca_key)
        .unwrap();
    let mut config = test_config(dir, &ca_key, None, &[("net", "r1")], &[("r1", r1)]);
    config.callers = callers.map(|c| {
        c.iter()
            .map(|(name, key)| {
                let public_key = (*key).to_owned();
                ((*name).to_owned(), CallerConfig { public_key })
            })
            .collect::<BTreeMap<_, _>>()
    });
    config
}

fn session_key() -> String {
    runner_key().public_key().to_openssh().unwrap()
}

fn web01() -> RequestBody {
    RequestBody {
        host: "web01".into(),
        public_key: session_key(),
        requester: "box".into(),
        reason: "upgrade".into(),
        context: None,
        window_minutes: None,
    }
}

fn trust_net() -> TrustBody {
    TrustBody {
        project: "net".into(),
        archive: base64::engine::general_purpose::STANDARD.encode(b"not a tar"),
        reason: "x".into(),
        requester: "box".into(),
        context: None,
    }
}

#[test]
fn keygen_never_overwrites() {
    let m = Machine::new("keygen");
    let first = m.run(&["keygen", "--name", "agent"]);
    assert_eq!(first.status.code(), Some(0), "{}", err(&first));
    let mode = std::fs::metadata(m.key_file())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    let written = std::fs::read(m.key_file()).unwrap();

    // What it prints is the daemon's table, and no part of the private key.
    let public = m.key().public_key().to_openssh().unwrap();
    assert_eq!(
        out(&first),
        format!("[callers.agent]\npublic_key = \"{public}\"\n")
    );
    let private = String::from_utf8(written.clone()).unwrap();
    let both = out(&first) + &err(&first);
    for line in private.lines().filter(|l| !l.starts_with("-----")) {
        assert!(!both.contains(line), "the private key was printed");
    }
    assert!(err(&first).contains("caller = \"agent\""));
    assert!(err(&first).contains("Add it last"));

    let again = m.run(&["keygen", "--name", "agent"]);
    assert_eq!(again.status.code(), Some(3), "{}", err(&again));
    assert!(out(&again).is_empty());
    assert_eq!(std::fs::read(m.key_file()).unwrap(), written);
}

#[test]
fn keygen_prints_a_table_the_daemon_reads_as_that_name() {
    for (name, header) in [("a.b", "[callers.\"a.b\"]"), ("c-d_1", "[callers.c-d_1]")] {
        let m = Machine::new(&format!("table-{name}"));
        let printed = out(&m.run(&["keygen", "--name", name]));
        assert!(printed.starts_with(header), "{printed}");
        let table: toml::Table = printed.parse().unwrap();
        assert!(table["callers"][name]["public_key"].is_str());
    }
    let m = Machine::new("no-flag");
    let out = m.run(&["keygen", "laptop"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(err(&out).contains("keygen needs --name"), "{}", err(&out));
    let m = Machine::new("bad-name");
    for args in [&["keygen", "--name", "a b"][..], &["keygen"]] {
        assert_eq!(m.run(args).status.code(), Some(2));
        assert!(!m.key_file().exists());
    }
}

#[tokio::test]
async fn the_cli_signs_once_it_has_a_key_and_a_name() {
    let m = Machine::new("signs");
    let public = m.keygen("agent");
    let dir = scratch("caller-signs-daemon");
    let (client, _d) = start_config(config(&dir, Some(&[("agent", &public)]), &runner_key())).await;
    let base = client.base().to_owned();
    blocking(move || {
        // A key with no name in the CLI's configuration signs nothing.
        m.configure(&base, None);
        let unsigned = m.run(&["status"]);
        assert_eq!(unsigned.status.code(), Some(11), "{}", err(&unsigned));
        assert!(err(&unsigned).contains("(unsigned)"));

        m.configure(&base, Some("agent"));
        let signed = m.run(&["status"]);
        assert_eq!(signed.status.code(), Some(0), "{}", err(&signed));
        let doctor = m.run(&["doctor"]);
        assert!(err(&doctor).contains("signing requests as agent"));

        // A `POST` is signed over the bytes sent.
        let signed = Client::new(&base).signed_by("agent", m.key());
        signed.request(&web01()).unwrap();
    })
    .await;
}

/// Plain http to another machine (final security review, S1): refused when
/// there is a key to sign with, since what is signed could be replayed by
/// whoever reads it; warned about, and done, when there is none. `0.0.0.0`
/// reaches this machine and is not loopback by name.
#[tokio::test]
async fn plain_http_to_another_machine_is_refused_with_a_key_and_warned_about_without() {
    let m = Machine::new("plain-http");
    let public = m.keygen("agent");
    let dir = scratch("caller-plain-http-daemon");
    let (client, _d) = start_config(config(&dir, None, &runner_key())).await;
    let here = client.base().to_owned();
    let port = here.rsplit(':').next().unwrap().to_owned();
    assert!(!public.is_empty());
    blocking(move || {
        let away = format!("http://0.0.0.0:{port}");
        let warnings = |o: &Output| err(o).matches("not encrypted").count();

        m.configure(&away, None);
        let status = m.run(&["status"]);
        assert_eq!(status.status.code(), Some(0), "{}", err(&status));
        assert_eq!(warnings(&status), 1, "{}", err(&status));
        assert_eq!(err(&status).lines().count(), 1, "{}", err(&status));

        m.configure(&away, Some("agent"));
        for args in [&["status"][..], &["request", "web01", "--reason", "x"]] {
            let refused = m.run(args);
            assert_eq!(refused.status.code(), Some(3), "{}", err(&refused));
            assert!(err(&refused).contains("https://"), "{}", err(&refused));
            assert!(out(&refused).is_empty(), "{}", out(&refused));
        }
        let doctor = m.run(&["doctor"]);
        assert_eq!(doctor.status.code(), Some(3), "{}", err(&doctor));
        assert!(err(&doctor).contains("https://"), "{}", err(&doctor));

        // This machine by name needs neither.
        for local in [here.clone(), here.replace("127.0.0.1", "localhost")] {
            m.configure(&local, Some("agent"));
            let status = m.run(&["status"]);
            assert_eq!(status.status.code(), Some(0), "{}", err(&status));
            assert_eq!(warnings(&status), 0, "{}", err(&status));
        }
    })
    .await;
}

#[tokio::test]
async fn a_key_that_cannot_be_read_stops_the_cli_before_it_sends() {
    let m = Machine::new("unreadable");
    m.keygen("agent");
    std::fs::write(m.key_file(), "not a key\n").unwrap();
    m.configure("http://127.0.0.1:1", Some("agent"));
    let status = m.run(&["status"]);
    assert_eq!(status.status.code(), Some(3), "{}", err(&status));
    assert!(err(&status).contains("caller_ed25519"));
}

/// The system's clocks, ten minutes slow.
struct Slow;

impl Host for Slow {
    fn now(&self) -> SystemTime {
        SystemTime::now() - Duration::from_secs(600)
    }

    fn monotonic(&self) -> Instant {
        Instant::now()
    }

    fn log(&self, _line: &str) {}

    fn deliver(&self, _batch: Vec<PushRequest>) {}
}

#[tokio::test]
async fn a_wrong_clock_is_named() {
    if skips_on_worker("gives a daemon in process a clock of its own") {
        return;
    }
    let m = Machine::new("clock");
    let public = m.keygen("agent");
    let dir = scratch("caller-clock-daemon");
    let config = config(&dir, Some(&[("agent", &public)]), &runner_key());
    let secrets = Secrets {
        ca_key: std::fs::read_to_string(&config.ca_key).unwrap(),
        apns_key: None,
    };
    let storage = Box::new(FileStorage::new(&config.state_dir));
    let daemon = Daemon::new(
        config,
        secrets,
        storage,
        Arc::new(Slow),
        shoephone::access::Limits::default(),
    )
    .unwrap();
    let app = Arc::new(daemon).router();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    blocking(move || {
        m.configure(&base, Some("agent"));
        let status = m.run(&["status"]);
        assert_eq!(status.status.code(), Some(11), "{}", err(&status));
        let said = err(&status);
        assert!(said.contains("clock"), "{said}");
        let seconds: u64 = said
            .split(" s ahead of the daemon's")
            .next()
            .and_then(|before| before.rsplit(' ').next())
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("no difference named: {said}"));
        assert!((598..=602).contains(&seconds), "{said}");
    })
    .await;
}

#[tokio::test]
async fn doctor_reports_a_key_the_daemon_does_not_know() {
    let m = Machine::new("unknown");
    m.keygen("agent");
    let dir = scratch("caller-unknown-daemon");
    let other = session_key();
    let (client, _d) = start_config(config(&dir, Some(&[("agent", &other)]), &runner_key())).await;
    let base = client.base().to_owned();
    blocking(move || {
        m.configure(&base, Some("agent"));
        let doctor = m.run(&["doctor"]);
        assert_eq!(doctor.status.code(), Some(11), "{}", err(&doctor));
        assert!(err(&doctor).contains("wrong_caller"), "{}", err(&doctor));
    })
    .await;
}

#[tokio::test]
async fn doctor_reports_a_caller_with_no_key() {
    let m = Machine::new("no-key");
    let dir = scratch("caller-no-key-daemon");
    let (client, _d) = start_config(config(&dir, None, &runner_key())).await;
    let base = client.base().to_owned();
    blocking(move || {
        m.configure(&base, Some("agent"));
        let doctor = m.run(&["doctor"]);
        assert_eq!(doctor.status.code(), Some(3), "{}", err(&doctor));
        assert!(err(&doctor).contains("is not there"), "{}", err(&doctor));
    })
    .await;
}

#[tokio::test]
async fn a_runner_signs_the_job_it_asks_about() {
    let r1 = runner_key();
    let agent = runner_key();
    let public = agent.public_key().to_openssh().unwrap();
    let dir = scratch("caller-runner-daemon");
    let (client, _d) = start_config(config(&dir, Some(&[("agent", &public)]), &r1)).await;
    let base = client.base().to_owned();
    blocking(move || {
        let filed = Client::new(&base)
            .signed_by("agent", agent)
            .trust(&trust_net())
            .unwrap();
        let runner = RunnerClient::new(&base, "r1", r1).unwrap();
        assert_eq!(runner.job(filed.id).unwrap().unwrap().id, filed.id);
        assert!(runner.job(filed.id + 1).unwrap().is_none());
    })
    .await;
}

/// A daemon with no `[callers]` table ignores the headers, as one from
/// before them does.
#[tokio::test]
async fn a_daemon_without_callers_accepts_a_signing_cli_and_runner() {
    let m = Machine::new("off");
    m.keygen("agent");
    let r1 = runner_key();
    let dir = scratch("caller-off-daemon");
    let (client, _d) = start_config(config(&dir, None, &r1)).await;
    let base = client.base().to_owned();
    blocking(move || {
        m.configure(&base, Some("agent"));
        assert_eq!(m.run(&["status"]).status.code(), Some(0));
        let signed = Client::new(&base).signed_by("agent", m.key());
        let filed = signed.trust(&trust_net()).unwrap();
        let runner = RunnerClient::new(&base, "r1", r1).unwrap();
        assert_eq!(runner.job(filed.id).unwrap().unwrap().id, filed.id);
        assert!(signed.kill_project("net").is_ok());
        let _: Value = json!(signed.status().unwrap());
    })
    .await;
}

/// One state directory, and the daemon's configuration with and without
/// its `[callers]` table. Each daemon started reads the directory afresh, so
/// going between the two is a restart.
struct Restarts {
    dir: PathBuf,
    on: Config,
    off: Config,
    agent: PrivateKey,
    r1: PrivateKey,
}

impl Restarts {
    fn new(name: &str) -> Self {
        let dir = scratch(&format!("caller-{name}"));
        let (agent, r1) = (runner_key(), runner_key());
        let public = agent.public_key().to_openssh().unwrap();
        let mut on = config(&dir, Some(&[("agent", &public)]), &r1);
        on.attest.insert(
            "board".into(),
            AttestServiceConfig {
                description: "Board admin action".into(),
            },
        );
        let mut off = on.clone();
        off.callers = None;
        Self {
            dir,
            on,
            off,
            agent,
            r1,
        }
    }

    /// A daemon that asks for signatures, and the caller's client.
    async fn signed(&self) -> Client {
        let (client, _d) = start_config(self.on.clone()).await;
        Client::new(client.base()).signed_by("agent", self.agent.clone())
    }

    /// What the approver is shown. Only a daemon with no `[callers]` table
    /// gives it out, until a phone or the page can sign in.
    async fn pending(&self) -> ApproverState {
        let (client, _d) = start_config(self.off.clone()).await;
        let url = format!("{}/api/pending", client.base());
        blocking(move || {
            let mut reply = ureq::get(url).call().unwrap();
            reply.body_mut().read_json().unwrap()
        })
        .await
    }

    /// The ledger's lines of `kind`.
    fn lines(&self, kind: &str) -> Vec<Value> {
        ledger_text(&self.dir)
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .filter(|l| l["kind"] == kind)
            .collect()
    }
}

#[tokio::test]
async fn the_verified_caller_is_shown_beside_the_claimed_requester() {
    let r = Restarts::new("shown-ssh");
    let client = r.signed().await;
    blocking(move || client.request(&web01()).unwrap()).await;

    let pending = r.pending().await.pending.unwrap();
    assert_eq!(pending.requester, "box");
    assert_eq!(pending.caller.as_deref(), Some("agent"));

    let client = r.signed().await;
    blocking(move || client.kill("web01").unwrap()).await;
    assert_eq!(r.lines("requested")[0]["caller"], "agent");
    assert_eq!(r.lines("declined")[0]["caller"], "agent");
}

#[tokio::test]
async fn a_jobs_caller_is_shown_and_ledgered() {
    let r = Restarts::new("shown-job");
    let (client, _d) = start_config(r.on.clone()).await;
    let base = client.base().to_owned();
    let (agent, r1) = (r.agent.clone(), r.r1.clone());
    blocking(move || {
        let filed = Client::new(&base)
            .signed_by("agent", agent)
            .trust(&trust_net())
            .unwrap();
        let polled = runner_post(&base, &r1, "r1", "/api/runner/poll", &json!({}), None);
        assert_eq!(polled.http, 200);
        let diff = "+ resource added\n";
        let scope = json!({
            "kind": "trust", "project": "net", "baseline": null,
            "candidate": "c".repeat(64), "diff": shoephone::store::sha256_hex(diff),
            "schema": "5".repeat(64), "policy_version": 1, "files_changed": 1,
            "lines_added": 1, "lines_removed": 0, "schema_changed": false,
        });
        let body = json!({ "id": filed.id, "scope": scope, "display": { "diff": diff } });
        let path = "/api/runner/submit";
        let sent = runner_post(&base, &r1, "r1", path, &body, Some(filed.id));
        assert_eq!(sent.http, 200, "{}", String::from_utf8_lossy(&sent.body));
    })
    .await;

    let job = r.pending().await.job.unwrap();
    assert_eq!(job.requester, "box");
    assert_eq!(job.caller.as_deref(), Some("agent"));
    assert_eq!(r.lines("trust_requested")[0]["caller"], "agent");
    // What a runner did has no caller.
    assert!(r.lines("review_started")[0].get("caller").is_none());

    let client = r.signed().await;
    blocking(move || client.kill_project("net").unwrap()).await;
    assert_eq!(r.lines("job_killed")[0]["caller"], "agent");
}

#[tokio::test]
async fn an_attest_requests_caller_is_shown_and_a_strangers_decline_has_none() {
    let r = Restarts::new("shown-attest");
    let client = r.signed().await;
    blocking(move || {
        client
            .attest(&AttestBody {
                service: "board".into(),
                fields: vec![AttestField {
                    key: "action".into(),
                    value: "add".into(),
                }],
                service_nonce: "c2VydmljZS1ub25jZS0xMjM0NTY3OA".into(),
                requester: "box".into(),
                reason: "x".into(),
                context: None,
            })
            .unwrap()
    })
    .await;

    let attest = r.pending().await.attest.unwrap();
    assert_eq!(attest.requester, "box");
    assert_eq!(attest.caller.as_deref(), Some("agent"));
    assert_eq!(r.lines("attest_requested")[0]["caller"], "agent");

    // The decline a daemon with no table takes from anyone names nobody.
    let (open, _d) = start_config(r.off.clone()).await;
    let url = format!("{}/api/decline", open.base());
    blocking(move || {
        ureq::post(url)
            .send_json(json!({ "id": attest.id }))
            .unwrap()
    })
    .await;
    assert!(r.lines("attest_declined")[0].get("caller").is_none());
}
