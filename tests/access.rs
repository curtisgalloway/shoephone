// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! Sign-in: with a `[callers]` table every route but the page, enrollment
//! and sign-in refuses whoever does not show the credential the route names,
//! and without one nothing changes. Driven by the daemon's own route table.

mod common;

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration as StdDuration, UNIX_EPOCH};

use base64::Engine as _;
use serde_json::{Value, json};
use shoephone::access::{ROUTES, Route, Who};
use shoephone::ca::UserCaFiles as _;
use shoephone::config::{CallerConfig, Config};
use shoephone::file_storage::FileStorage;
use shoephone::host::{Host, Instant, Secrets, SystemTime};
use shoephone::notify::PushRequest;
use shoephone::request_auth::{CALLER, RUNNER, Scheme};
use shoephone::server::Daemon;
use ssh_key::PrivateKey;

use common::*;

/// The system's clocks and the log kept.
#[derive(Default)]
struct TestHost {
    lines: Mutex<Vec<String>>,
    /// On the Worker the object logs, and this is asked of it.
    object: Option<PathBuf>,
}

impl TestHost {
    fn logged_lines(&self) -> usize {
        let Some(dir) = &self.object else {
            return self.lines.lock().unwrap().len();
        };
        let (status, body) = hook(dir, "GET", "log", None);
        assert_eq!(status, 200);
        serde_json::from_slice::<Vec<String>>(&body).unwrap().len()
    }
}

impl Host for TestHost {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }

    fn monotonic(&self) -> Instant {
        Instant::now()
    }

    fn log(&self, line: &str) {
        self.lines.lock().unwrap().push(line.to_owned());
    }

    fn deliver(&self, _batch: Vec<PushRequest>) {}
}

/// A state directory, its configuration and the keys that configuration
/// names.
struct Setup {
    dir: PathBuf,
    config: Config,
    agent: PrivateKey,
    r1: PrivateKey,
    r2: PrivateKey,
}

fn setup(name: &str, callers: bool) -> Setup {
    let dir = scratch(&format!("access-{name}"));
    let ca_key = dir.join("user_ca");
    shoephone::ca::UserCa::generate("test CA")
        .unwrap()
        .write_openssh_file(&ca_key)
        .unwrap();
    let (agent, r1, r2) = (runner_key(), runner_key(), runner_key());
    let mut config = test_config(
        &dir,
        &ca_key,
        None,
        &[("net", "r1")],
        &[("r1", &r1), ("r2", &r2)],
    );
    if callers {
        let public_key = agent.public_key().to_openssh().unwrap();
        config.callers = Some(BTreeMap::from([(
            "agent".to_owned(),
            CallerConfig { public_key },
        )]));
    }
    Setup {
        dir,
        config,
        agent,
        r1,
        r2,
    }
}

/// A daemon over `config` on a port of its own, and its host.
async fn run(config: &Config) -> (String, Arc<TestHost>) {
    if on_worker() {
        let (client, _daemon) = start_remembering(config.clone()).await;
        let host = TestHost {
            object: Some(config.state_dir.clone()),
            ..TestHost::default()
        };
        return (client.base().to_owned(), Arc::new(host));
    }
    let host = Arc::new(TestHost::default());
    let secrets = Secrets {
        ca_key: std::fs::read_to_string(&config.ca_key).unwrap(),
        apns_key: None,
    };
    let storage = Box::new(FileStorage::new(&config.state_dir));
    let daemon = Daemon::new(
        config.clone(),
        secrets,
        storage,
        host.clone(),
        shoephone::access::Limits::default(),
    )
    .unwrap();
    let app = Arc::new(daemon).router();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}"), host)
}

type Headers = Vec<(&'static str, String)>;

fn unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Who signs a request.
struct Signer<'a> {
    scheme: &'static Scheme,
    key: &'a PrivateKey,
    name: &'a str,
}

impl Signer<'_> {
    /// The signature headers of one request.
    fn at(
        &self,
        ts: u64,
        nonce: &str,
        method: &str,
        path: &str,
        body: &[u8],
        job: Option<u64>,
    ) -> Headers {
        let message = self.scheme.canonical(method, path, body, job, ts, nonce);
        let signature = self.scheme.sign(self.key, &message).unwrap();
        vec![
            (self.scheme.name_header, self.name.to_owned()),
            (self.scheme.signature_header, signature),
            (self.scheme.timestamp_header, ts.to_string()),
            (self.scheme.nonce_header, nonce.to_owned()),
        ]
    }
}

impl Setup {
    fn agent(&self) -> Signer<'_> {
        Signer {
            scheme: &CALLER,
            key: &self.agent,
            name: "agent",
        }
    }

    fn r1(&self) -> Signer<'_> {
        Signer {
            scheme: &RUNNER,
            key: &self.r1,
            name: "r1",
        }
    }

    fn r2(&self) -> Signer<'_> {
        Signer {
            scheme: &RUNNER,
            key: &self.r2,
            name: "r2",
        }
    }

    fn ledger(&self) -> Vec<u8> {
        ledger_text(&self.dir).into_bytes()
    }

    fn state(&self) -> Vec<u8> {
        saved_state(&self.dir).unwrap_or_default().into_bytes()
    }
}

/// A reply's status and body.
struct Got {
    http: u16,
    body: Vec<u8>,
}

impl Got {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_default()
    }

    fn refusal(&self) -> (u16, String) {
        (
            self.http,
            self.json()["code"].as_str().unwrap_or_default().to_owned(),
        )
    }
}

fn send(base: &str, method: &str, path: &str, headers: &Headers, body: &[u8]) -> Got {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(StdDuration::from_secs(10)))
        .build()
        .into();
    let url = format!("{base}{path}");
    let response = if method == "GET" {
        let mut request = agent.get(&url);
        for (k, v) in headers {
            request = request.header(*k, v);
        }
        request.call().unwrap()
    } else {
        let mut request = agent.post(&url).header("content-type", "application/json");
        for (k, v) in headers {
            request = request.header(*k, v);
        }
        request.send(body).unwrap()
    };
    let http = response.status().as_u16();
    let body = response.into_body().read_to_vec().unwrap();
    Got { http, body }
}

/// The path of `route` with an id in it.
fn concrete(route: &Route) -> String {
    route.path.replace("{id}", "1")
}

/// The job id a runner's signature on `route` covers, for a body of `{}`.
fn job_of(route: &Route) -> Option<u64> {
    route.path.contains("{id}").then_some(1)
}

/// A body that changes nothing wherever it gets to.
fn body_of(route: &Route) -> &'static [u8] {
    if route.method == "POST" { b"{}" } else { b"" }
}

/// Whether `who` lets in a caller and a runner once sign-in is on.
fn takes(who: Who) -> (bool, bool) {
    match who {
        Who::Open | Who::Device => (false, false),
        Who::Caller | Who::CallerOrDevice => (true, false),
        Who::CallerOrRunner => (true, true),
        Who::Runner => (false, true),
    }
}

/// File a request for web01, signed by the caller.
fn file_request(s: &Setup, base: &str) {
    let session_key = runner_key().public_key().to_openssh().unwrap();
    let body = serde_json::to_vec(&json!({
        "host": "web01", "public_key": session_key, "requester": "box", "reason": "upgrade",
    }))
    .unwrap();
    let headers = s
        .agent()
        .at(unix(), "file", "POST", "/api/request", &body, None);
    let got = send(base, "POST", "/api/request", &headers, &body);
    assert_eq!(got.http, 200, "{}", got.json());
}

#[tokio::test]
async fn with_no_callers_table_nothing_needs_sign_in() {
    let s = setup("off", false);
    let (base, _host) = run(&s.config).await;
    blocking(move || {
        for route in ROUTES {
            let got = send(
                &base,
                route.method.as_str(),
                &concrete(route),
                &Vec::new(),
                body_of(route),
            );
            if route.who == Who::Runner {
                assert_eq!(
                    got.refusal(),
                    (401, "unsigned".into()),
                    "{}: as before",
                    route.path
                );
            } else if route.path.starts_with("/api/signin/") {
                assert_eq!((got.http, got.body.len()), (404, 0), "{}", route.path);
            } else {
                assert_ne!(got.http, 401, "{}", route.path);
            }
        }
    })
    .await;
}

#[tokio::test]
async fn every_route_refuses_nobody_the_wrong_kind_a_replay_and_a_stale_time() {
    let s = setup("on", true);
    let (base, host) = run(&s.config).await;
    blocking(move || {
        file_request(&s, &base);
        // One good call of each kind on each route that takes one, to have
        // something to replay.
        let mut replays = Vec::new();
        for (n, route) in ROUTES.iter().enumerate() {
            let (method, path) = (route.method.as_str(), concrete(route));
            let (caller, runner) = takes(route.who);
            let mut signers = Vec::new();
            if caller {
                signers.push((s.agent(), None));
            }
            if runner {
                signers.push((s.r1(), job_of(route)));
            }
            for (signer, job) in signers {
                let nonce = format!("first-{n}-{}", signer.name);
                let body = body_of(route);
                let headers = signer.at(unix(), &nonce, method, &path, body, job);
                let got = send(&base, method, &path, &headers, body);
                assert_ne!(got.http, 401, "{method} {path}: {}", got.json());
                replays.push((route, headers, signer.name.to_owned()));
            }
        }
        assert!(replays.len() > 10);

        let (ledger, state) = (s.ledger(), s.state());
        let lines = host.logged_lines();
        let saved: Value = serde_json::from_slice(&state).unwrap();
        assert!(!saved["grants"]["pending"].is_null());

        for (route, headers, name) in &replays {
            let got = send(
                &base,
                route.method.as_str(),
                &concrete(route),
                headers,
                body_of(route),
            );
            assert_eq!(
                got.refusal(),
                (401, "stale_signature".into()),
                "{} replayed by {name}",
                route.path
            );
        }

        for (n, route) in ROUTES.iter().enumerate() {
            if route.who == Who::Open {
                continue;
            }
            let (method, path) = (route.method.as_str(), concrete(route));
            let body = body_of(route);
            let job = job_of(route);
            let (caller, runner) = takes(route.who);
            let refused = |headers: Headers, code: &str, what: &str| {
                let got = send(&base, method, &path, &headers, body);
                assert_eq!(
                    got.refusal(),
                    (401, code.to_owned()),
                    "{method} {path}: {what}"
                );
                got.json()
            };
            let now = unix();
            let nonce = |what: &str| format!("{what}-{n}");
            let by_agent =
                |ts, what: &str| s.agent().at(ts, &nonce(what), method, &path, body, None);
            let by_runner = |ts, what: &str| s.r1().at(ts, &nonce(what), method, &path, body, job);

            // Nobody.
            let code = if route.who == Who::Device {
                "signin_required"
            } else {
                "unsigned"
            };
            refused(Vec::new(), code, "nobody");

            // The wrong kind.
            if route.who == Who::Device {
                refused(by_agent(now, "d1"), "wrong_caller", "a caller");
                refused(by_runner(now, "d2"), "signin_required", "a runner");
                continue;
            }
            if !caller {
                refused(by_agent(now, "k1"), "unsigned", "a caller");
            }
            if !runner {
                refused(by_runner(now, "k2"), "unsigned", "a runner");
            }

            if caller {
                let stranger = Signer {
                    scheme: &CALLER,
                    key: &s.r1,
                    name: "agent",
                };
                refused(
                    stranger.at(now, &nonce("c1"), method, &path, body, None),
                    "wrong_caller",
                    "another key",
                );
                let unknown = Signer {
                    scheme: &CALLER,
                    key: &s.agent,
                    name: "nobody",
                };
                refused(
                    unknown.at(now - 3600, &nonce("c2"), method, &path, body, None),
                    "wrong_caller",
                    "an unknown name, told nothing about the time",
                );
                let message = RUNNER.canonical(method, &path, body, None, now, &nonce("c3"));
                let mut headers = by_agent(now, "c3");
                headers[1].1 = RUNNER.sign(&s.agent, &message).unwrap();
                refused(headers, "wrong_caller", "a runner's text and namespace");
                let reply = refused(by_agent(now - 120, "c4"), "clock_skew", "slow");
                assert!(reply["now"].as_u64().unwrap() >= now);
                refused(by_agent(now + 120, "c5"), "clock_skew", "fast");
            }
            if runner {
                let message = CALLER.canonical(method, &path, body, job, now, &nonce("r1"));
                let mut headers = by_runner(now, "r1");
                headers[1].1 = CALLER.sign(&s.r1, &message).unwrap();
                refused(headers, "wrong_runner", "a caller's text and namespace");
                refused(by_runner(now - 120, "r2"), "stale_signature", "slow");
            }
        }

        assert_eq!(s.ledger(), ledger, "no ledger line");
        assert_eq!(s.state(), state, "no state write, no nonce, nothing lost");
        assert_eq!(host.logged_lines(), lines, "no log line");
    })
    .await;
}

/// Send a `POST`'s headers and none of its body, and read the status line.
fn headers_only(base: &str, path: &str, headers: &Headers, length: u64) -> String {
    let address = base.strip_prefix("http://").unwrap();
    // A Worker's instance is named in the path.
    let (address, prefix) = address.split_at(address.find('/').unwrap_or(address.len()));
    let mut socket = std::net::TcpStream::connect(address).unwrap();
    socket
        .set_read_timeout(Some(StdDuration::from_secs(5)))
        .unwrap();
    let mut head = format!(
        "POST {prefix}{path} HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\nContent-Length: {length}\r\n"
    );
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    socket.write_all(head.as_bytes()).unwrap();
    let mut reply = [0u8; 32];
    let n = socket
        .read(&mut reply)
        .unwrap_or_else(|e| panic!("{path}: no reply without a body: {e}"));
    String::from_utf8_lossy(&reply[..n])
        .lines()
        .next()
        .unwrap_or_default()
        .to_owned()
}

#[tokio::test]
async fn an_oversized_unsigned_body_is_not_read() {
    let s = setup("oversized", true);
    let (base, _host) = run(&s.config).await;
    blocking(move || {
        for route in ROUTES {
            if route.method != "POST" || route.who == Who::Open {
                continue;
            }
            let status = headers_only(&base, route.path, &Vec::new(), 1 << 40);
            assert!(status.contains("401"), "{}: {status}", route.path);
        }
        // A name the daemon does not know is refused as early.
        let stranger = Signer {
            scheme: &CALLER,
            key: &s.agent,
            name: "nobody",
        };
        let headers = stranger.at(unix(), "n", "POST", "/api/trust", b"", None);
        let status = headers_only(&base, "/api/trust", &headers, 1 << 40);
        assert!(status.contains("401"), "{status}");

        // A signature does not lift the limit.
        let body = vec![b' '; 1024 * 1024 + 1];
        let path = "/api/runner/recipes";
        let headers = s.r1().at(unix(), "big", "POST", path, &body, None);
        assert_eq!(send(&base, "POST", path, &headers, &body).http, 413);
    })
    .await;
}

#[tokio::test]
async fn a_callers_post_cannot_be_replayed_after_a_restart() {
    let s = setup("replay", true);
    let (base, _host) = run(&s.config).await;
    let post = s.agent().at(unix(), "p", "POST", "/api/kill", b"{}", None);
    let get = s.agent().at(unix(), "g", "GET", "/api/status", b"", None);
    let (p, g) = (post.clone(), get.clone());
    blocking(move || {
        assert_eq!(send(&base, "POST", "/api/kill", &p, b"{}").http, 400);
        assert_eq!(send(&base, "GET", "/api/status", &g, b"").http, 200);
    })
    .await;
    let saved: Value = serde_json::from_slice(&s.state()).unwrap();
    assert_eq!(saved["caller_nonces"].as_array().unwrap().len(), 1);
    assert!(saved["nonces"].as_array().unwrap().is_empty());

    let (next, _host) = run(&s.config).await;
    blocking(move || {
        assert_eq!(
            send(&next, "POST", "/api/kill", &post, b"{}").refusal(),
            (401, "stale_signature".into())
        );
        // A `GET`'s nonce is kept in memory alone.
        assert_eq!(send(&next, "GET", "/api/status", &get, b"").http, 200);
    })
    .await;
}

#[tokio::test]
async fn a_callers_nonce_and_a_runners_do_not_collide() {
    let s = setup("nonces", true);
    let (base, _host) = run(&s.config).await;
    blocking(move || {
        let ts = unix();
        let path = "/api/job/1";
        let agent = s.agent().at(ts, "same", "GET", path, b"", None);
        let runner = s.r1().at(ts, "same", "GET", path, b"", Some(1));
        for headers in [&agent, &runner] {
            assert_eq!(
                send(&base, "GET", path, headers, b"").refusal(),
                (404, "no_such_job".into())
            );
        }
    })
    .await;
}

#[tokio::test]
async fn a_runner_sees_only_its_own_jobs() {
    let s = setup("jobs", true);
    let (base, _host) = run(&s.config).await;
    blocking(move || {
        let archive = base64::engine::general_purpose::STANDARD.encode(b"not a tar");
        let body =
            serde_json::to_vec(&json!({"project": "net", "archive": archive, "reason": "x"}))
                .unwrap();
        let headers = s.agent().at(unix(), "t", "POST", "/api/trust", &body, None);
        let filed = send(&base, "POST", "/api/trust", &headers, &body);
        assert_eq!(filed.http, 200, "{}", filed.json());
        let id = filed.json()["id"].as_u64().unwrap();
        let path = format!("/api/job/{id}");

        let own = s.r1().at(unix(), "a", "GET", &path, b"", Some(id));
        assert_eq!(send(&base, "GET", &path, &own, b"").json()["id"], id);
        let other = s.r2().at(unix(), "b", "GET", &path, b"", Some(id));
        assert_eq!(
            send(&base, "GET", &path, &other, b"").refusal(),
            (404, "no_such_job".into())
        );
        let caller = s.agent().at(unix(), "c", "GET", &path, b"", None);
        assert_eq!(send(&base, "GET", &path, &caller, b"").json()["id"], id);
    })
    .await;
}

#[tokio::test]
async fn a_bad_id_is_told_only_to_a_caller_whose_signature_holds() {
    let s = setup("bad-id", true);
    let (base, _host) = run(&s.config).await;
    blocking(move || {
        for path in ["/api/job/abc", "/api/request/abc", "/api/attest/abc"] {
            let good = s.agent().at(unix(), path, "GET", path, b"", None);
            assert_eq!(send(&base, "GET", path, &good, b"").http, 400, "{path}");
            // No name, known or not, is told apart by what is signed wrong.
            for name in ["agent", "nobody"] {
                let forged = Signer {
                    scheme: &CALLER,
                    key: &s.r1,
                    name,
                };
                let headers = forged.at(unix(), name, "GET", path, b"", None);
                assert_eq!(
                    send(&base, "GET", path, &headers, b"").refusal(),
                    (401, "wrong_caller".into()),
                    "{path} {name}"
                );
            }
        }
    })
    .await;
}

#[tokio::test]
async fn a_poll_is_signed_for_no_job_whatever_its_body_holds() {
    for callers in [false, true] {
        let s = setup("poll-id", callers);
        let (base, _host) = run(&s.config).await;
        blocking(move || {
            for path in ["/api/runner/poll", "/api/runner/recipes"] {
                let body: &[u8] = if path.ends_with("poll") {
                    br#"{"id":7}"#
                } else {
                    br#"{"id":7,"recipes":[]}"#
                };
                let headers = s.r1().at(unix(), path, "POST", path, body, None);
                let got = send(&base, "POST", path, &headers, body);
                assert_eq!(got.http, 200, "{path} {callers}: {}", got.json());
            }
        })
        .await;
    }
}
