// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! CLI-side behavior that does not need the daemon in the loop: per-host
//! session keys, atomic certificate writes, and how transport failures map
//! onto exit codes.

use std::io::Read;
use std::path::PathBuf;
use std::time::Duration;

use shoephone::ca::UserCaFiles as _;
use shoephone::client::Client;
use shoephone::exit::Status;
use shoephone::runner::client::RunnerClient;
use shoephone::session::Session;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("shoephone-cli-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn for_host_gives_distinct_keys_under_expected_paths() {
    let base = scratch("distinct-hosts");
    let a = Session::for_host(base.clone(), "host-a").unwrap();
    let b = Session::for_host(base.clone(), "host-b").unwrap();
    assert_eq!(a.dir(), base.join("hosts").join("host-a"));
    assert_eq!(b.dir(), base.join("hosts").join("host-b"));
    assert_eq!(a.key_path(), base.join("hosts/host-a/session_ed25519"));
    assert_eq!(b.key_path(), base.join("hosts/host-b/session_ed25519"));

    let key_a = a.public_key().unwrap();
    let key_b = b.public_key().unwrap();
    assert!(key_a.starts_with("ssh-ed25519 "));
    assert!(key_b.starts_with("ssh-ed25519 "));
    assert_ne!(key_a, key_b, "each host must get its own keypair");
    assert!(a.key_path().exists());
    assert!(b.key_path().exists());

    std::fs::remove_dir_all(&base).unwrap();
}

#[test]
fn for_host_refuses_unsafe_host_names() {
    let base = scratch("unsafe-hosts");
    assert!(Session::for_host(base.clone(), "../x").is_err());
    assert!(Session::for_host(base.clone(), "a/b").is_err());
    assert!(Session::for_host(base.clone(), ".hidden").is_err());
    std::fs::remove_dir_all(&base).unwrap();
}

#[test]
fn write_certificate_is_atomic_and_leaves_no_tmp_file() {
    let base = scratch("atomic-cert");
    let session = Session::for_host(base.clone(), "web01").unwrap();
    session.public_key().unwrap();
    session
        .write_certificate("  ssh-ed25519-cert-v01@openssh.com AAAAsomefakecert  ")
        .unwrap();

    let cert_path = session.cert_path();
    let content = std::fs::read_to_string(&cert_path).unwrap();
    assert_eq!(
        content,
        "ssh-ed25519-cert-v01@openssh.com AAAAsomefakecert\n"
    );

    let leftovers: Vec<_> = std::fs::read_dir(cert_path.parent().unwrap())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
        .collect();
    assert!(leftovers.is_empty(), "leftover tmp files: {leftovers:?}");

    std::fs::remove_dir_all(&base).unwrap();
}

/// A timeout after the connection is already open is ambiguous: the daemon
/// may have received and acted on the request before the response never
/// arrived.
#[test]
fn timeout_after_connecting_is_retry_unknown() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            // Accept and hold the connection open, but never write a
            // response, so the client's request eventually times out
            // waiting for one.
            let mut stream = stream;
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            std::thread::sleep(Duration::from_secs(5));
        }
    });

    let client = Client::with_timeout(&format!("http://{addr}"), Duration::from_millis(300));
    let err = client.status().unwrap_err();
    assert_eq!(err.status(), Status::RetryUnknown);
}

/// Nothing listening at all fails the connection outright: the daemon was
/// never reached, so this is unambiguous.
#[test]
fn refused_connection_is_unreachable() {
    let client = Client::new("http://127.0.0.1:1");
    let err = client.status().unwrap_err();
    assert_eq!(err.status(), Status::Unreachable);
}

// ---------------------------------------------------------------------
// The binary itself: stdout piped, stdin closed, NO_COLOR=1, as CI runs it
// ---------------------------------------------------------------------

mod common;

use std::process::{Command, Output, Stdio};

use serde_json::json;

fn shoephone(args: &[&str], dir: &std::path::Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_shoephone"));
    cmd.args(args)
        .current_dir(dir)
        .env("NO_COLOR", "1")
        .env_remove("SHOEPHONE_DAEMON")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn git(dir: &std::path::Path, args: &[&str]) {
    let status = Command::new("git")
        .args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
        ])
        .args(args)
        .current_dir(dir)
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?} failed");
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn trust_in_dirty_tree_exits_3() {
    let repo = scratch("dirty-tree");
    git(&repo, &["init", "-q"]);
    std::fs::write(repo.join("main.tf"), "# one\n").unwrap();
    git(&repo, &["add", "main.tf"]);
    git(&repo, &["commit", "-q", "-m", "one"]);
    std::fs::write(repo.join("main.tf"), "# two\n").unwrap();

    let out = shoephone(
        &[
            "trust",
            "net",
            "--reason",
            "r",
            "--daemon",
            "http://127.0.0.1:1",
        ],
        &repo,
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(3), "stderr: {}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("git status"),
        "{}",
        text(&out.stderr)
    );
    assert!(out.stdout.is_empty());
}

#[test]
fn trust_outside_a_repository_exits_3() {
    let dir = scratch("not-a-repo");
    let out = shoephone(
        &[
            "trust",
            "net",
            "--reason",
            "r",
            "--daemon",
            "http://127.0.0.1:1",
        ],
        &dir,
    )
    .env("GIT_CEILING_DIRECTORIES", dir.parent().unwrap())
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(3), "stderr: {}", text(&out.stderr));
}

#[test]
fn apply_missing_manifest_exits_3() {
    let dir = scratch("no-manifest");
    let out = shoephone(
        &[
            "apply",
            "net",
            "--manifest",
            "does-not-exist.json",
            "--reason",
            "r",
            "--daemon",
            "http://127.0.0.1:1",
        ],
        &dir,
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(3), "stderr: {}", text(&out.stderr));
    assert!(out.stdout.is_empty());
}

#[test]
fn apply_oversized_manifest_exits_30() {
    let dir = scratch("big-manifest");
    std::fs::write(dir.join("m.json"), vec![b' '; 64 * 1024 + 1]).unwrap();
    let out = shoephone(
        &[
            "apply",
            "net",
            "--manifest",
            "m.json",
            "--reason",
            "r",
            "--daemon",
            "http://127.0.0.1:1",
        ],
        &dir,
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(30), "stderr: {}", text(&out.stderr));
}

#[test]
fn skill_mentions_trust_and_apply() {
    let dir = scratch("skill");
    let out = shoephone(&["--skill"], &dir).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let skill = text(&out.stdout);
    for needle in [
        "shoephone trust",
        "shoephone apply",
        "outcome_unknown",
        "102",
        "never retry",
    ] {
        assert!(skill.contains(needle), "SKILL.md lacks {needle:?}");
    }
}

fn run_apply_against_daemon(
    result: &'static str,
    category: &'static str,
    extra: &'static [&'static str],
    name: &str,
) -> Output {
    let dir = scratch(name);
    std::fs::write(dir.join("m.json"), "{}").unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let key = common::runner_key();
        let (client, _d) = common::start_runners(&dir, &[("net", "r1")], &[("r1", &key)]).await;
        let base = client.base().to_owned();
        let mut args = vec![
            "apply",
            "net",
            "--manifest",
            "m.json",
            "--reason",
            "r",
            "--daemon",
            &base,
        ];
        args.extend_from_slice(extra);
        let mut child = shoephone(&args, &dir).spawn().unwrap();
        let client = std::sync::Arc::new(client);
        let c = client.clone();
        let id = common::blocking(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            loop {
                if let Some(job) = c.status().unwrap().job {
                    return Some((job.id, child));
                }
                if child.try_wait().unwrap().is_some() || std::time::Instant::now() > deadline {
                    return None;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        })
        .await;
        let Some((id, child)) = id else {
            panic!("the binary never filed a job");
        };
        let (b2, k2) = (base.clone(), key.clone());
        let errors = if result == "plan_failed" {
            vec!["a.b: Bad thing: it went wrong"]
        } else {
            Vec::new()
        };
        let reply = common::blocking(move || {
            common::runner_post(&b2, &k2, "r1", "/api/runner/poll", &json!({}), None);
            common::runner_post(
                &b2,
                &k2,
                "r1",
                "/api/runner/refuse",
                &json!({
                    "id": id,
                    "result": result,
                    "failure": {
                        "category": category,
                        "addresses": ["a.b"],
                        "detail": null,
                        "errors": errors,
                    },
                }),
                Some(id),
            )
        })
        .await;
        assert_eq!(reply.http, 200, "{}", text(&reply.body));
        common::blocking(move || child.wait_with_output().unwrap()).await
    })
}

#[test]
fn apply_refused_exits_30_with_category_on_stderr() {
    let out = run_apply_against_daemon("refused", "policy", &[], "apply-refused");
    assert_eq!(out.status.code(), Some(30), "stderr: {}", text(&out.stderr));
    let err = text(&out.stderr);
    assert!(err.contains("policy"), "{err}");
    assert!(err.contains("a.b"), "{err}");
    assert!(!err.contains("error:"), "{err}");
}

#[test]
fn apply_plan_failed_exits_100_and_json_has_the_shape() {
    let out = run_apply_against_daemon("plan_failed", "tf_error", &["--json"], "apply-planfail");
    assert_eq!(
        out.status.code(),
        Some(100),
        "stderr: {}",
        text(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["empty"], false);
    let r = &v["result"];
    assert_eq!(r["project"], "net");
    assert_eq!(r["kind"], "apply");
    assert_eq!(r["outcome"], "plan_failed");
    assert_eq!(r["category"], "tf_error");
    assert_eq!(r["addresses"], json!(["a.b"]));
    assert_eq!(r["errors"], json!(["a.b: Bad thing: it went wrong"]));
    assert!(r["counts"].is_null());
    let err = text(&out.stderr);
    assert!(
        err.contains("shoephone: error: a.b: Bad thing: it went wrong"),
        "{err}"
    );
    assert!(r["changed_variables"].is_null());
}

#[test]
fn apply_json_carries_counts_and_changed_variables() {
    let dir = scratch("apply-summary");
    std::fs::write(dir.join("m.json"), "{}").unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let out = rt.block_on(async {
        let key = common::runner_key();
        let (client, _d) = common::start_runners(&dir, &[("net", "r1")], &[("r1", &key)]).await;
        let base = client.base().to_owned();
        let mut child = shoephone(
            &[
                "apply",
                "net",
                "--manifest",
                "m.json",
                "--reason",
                "r",
                "--daemon",
                &base,
                "--json",
            ],
            &dir,
        )
        .spawn()
        .unwrap();
        let client = std::sync::Arc::new(client);
        let c = client.clone();
        let (id, child) = common::blocking(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            loop {
                if let Some(job) = c.status().unwrap().job {
                    return (job.id, child);
                }
                assert!(
                    child.try_wait().unwrap().is_none(),
                    "the binary exited early"
                );
                assert!(std::time::Instant::now() < deadline, "no job filed");
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        })
        .await;
        let hex = |c: char| c.to_string().repeat(64);
        let sha = |t: &str| shoephone::store::sha256_hex(t);
        let record = shoephone::store::TrustRecord {
            project: "net".into(),
            digest: hex('1'),
            schema: hex('2'),
            job: 1,
            at: 1,
        };
        shoephone::store::Store::new(&dir)
            .save_trusted(&[record])
            .unwrap();
        let manifest = r#"{"region":"us-east-1"}"#;
        let addresses = "create a.b\n";
        let (b2, k2) = (base.clone(), key.clone());
        let scope = json!({
            "kind": "apply", "project": "net", "revision": hex('1'), "schema": hex('2'),
            "manifest": sha(manifest), "baseline_manifest": null, "baseline_status": "none",
            "plan": hex('3'), "destructive": false,
            "counts": { "create": 1, "update": 0, "replace": 0, "delete": 0 },
            "addresses": sha(addresses),
        });
        let display = json!({
            "manifest": manifest, "baseline_manifest": null, "address_text": addresses,
        });
        let reply = common::blocking(move || {
            common::runner_post(&b2, &k2, "r1", "/api/runner/poll", &json!({}), None);
            common::runner_post(
                &b2,
                &k2,
                "r1",
                "/api/runner/submit",
                &json!({ "id": id, "scope": scope, "display": display }),
                Some(id),
            )
        })
        .await;
        assert_eq!(reply.http, 200, "{}", text(&reply.body));
        let b3 = base.clone();
        common::blocking(move || {
            ureq::post(format!("{b3}/api/test/approve_job"))
                .send_json(json!({ "id": id }))
                .unwrap();
        })
        .await;
        let (b4, k4) = (base.clone(), key.clone());
        let reply = common::blocking(move || {
            common::runner_post(
                &b4,
                &k4,
                "r1",
                "/api/runner/claim",
                &json!({ "id": id }),
                Some(id),
            );
            common::runner_post(
                &b4,
                &k4,
                "r1",
                "/api/runner/finish",
                &json!({ "id": id, "result": "applied" }),
                Some(id),
            )
        })
        .await;
        assert_eq!(reply.http, 200, "{}", text(&reply.body));
        common::blocking(move || child.wait_with_output().unwrap()).await
    });
    assert_eq!(out.status.code(), Some(0), "stderr: {}", text(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let r = &v["result"];
    assert_eq!(r["outcome"], "applied");
    assert_eq!(
        r["counts"],
        json!({"create": 1, "update": 0, "replace": 0, "delete": 0})
    );
    assert_eq!(r["changed_variables"], json!(["region"]));
    assert!(!text(&out.stdout).contains("us-east-1"));
}

/// A scripted daemon: answers a job filing with job 7, and each
/// `GET /api/job/7` with the next `(status, body)` from `polls`, repeating
/// the last one.
fn scripted_daemon(polls: Vec<(u16, serde_json::Value)>) -> String {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        let mut polls = polls.into_iter().peekable();
        let mut last = (500, json!({}));
        for sock in listener.incoming() {
            let mut sock = sock.unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let head = loop {
                let n = sock.read(&mut buf).unwrap();
                raw.extend_from_slice(&buf[..n]);
                let t = String::from_utf8_lossy(&raw).into_owned();
                if let Some(end) = t.find("\r\n\r\n") {
                    let len = t[..end]
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length: ")
                                .and_then(|v| v.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    if raw.len() >= end + 4 + len || n == 0 {
                        break t[..end].to_string();
                    }
                }
            };
            let (status, body) = if head.starts_with("POST /api/") {
                (
                    200,
                    json!({ "id": 7, "match_code": "ABCD-EFGH", "expires": 0 }),
                )
            } else {
                if let Some(next) = polls.next() {
                    last = next;
                }
                last.clone()
            };
            let body = body.to_string();
            let _ = write!(
                sock,
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    base
}

fn job_state(kind: &str, state: &str) -> (u16, serde_json::Value) {
    (
        200,
        json!({ "id": 7, "project": "net", "kind": kind, "state": state }),
    )
}

fn forgotten() -> (u16, serde_json::Value) {
    (
        404,
        json!({ "code": "no_such_job", "error": "no job with that id" }),
    )
}

fn apply_against(base: &str, name: &str) -> Output {
    let dir = scratch(name);
    std::fs::write(dir.join("m.json"), "{}").unwrap();
    shoephone(
        &[
            "apply",
            "net",
            "--manifest",
            "m.json",
            "--reason",
            "r",
            "--daemon",
            base,
        ],
        &dir,
    )
    .output()
    .unwrap()
}

#[test]
fn a_job_forgotten_before_its_approval_exits_22() {
    let base = scripted_daemon(vec![job_state("apply", "working"), forgotten()]);
    let out = apply_against(&base, "forgotten-early");
    assert_eq!(out.status.code(), Some(22), "stderr: {}", text(&out.stderr));
    assert!(!text(&out.stderr).contains("outcome is unknown"));
}

#[test]
fn a_job_forgotten_after_its_claim_exits_102() {
    for state in ["approved", "claimed"] {
        let base = scripted_daemon(vec![job_state("apply", state), forgotten()]);
        let out = apply_against(&base, &format!("forgotten-{state}"));
        assert_eq!(
            out.status.code(),
            Some(102),
            "{state}: {}",
            text(&out.stderr)
        );
    }
}

#[test]
fn a_failed_trust_is_reported_as_a_trust() {
    let repo = scratch("trust-failed");
    git(&repo, &["init", "-q"]);
    std::fs::write(repo.join("main.tf"), "# one\n").unwrap();
    git(&repo, &["add", "main.tf"]);
    git(&repo, &["commit", "-q", "-m", "one"]);
    let done = json!({
        "id": 7, "project": "net", "kind": "trust", "state": "done",
        "result": "apply_failed",
        "failure": { "category": "plan_lost", "addresses": [], "detail": null },
    });
    let base = scripted_daemon(vec![(200, done)]);
    let out = shoephone(&["trust", "net", "--reason", "r", "--daemon", &base], &repo)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(101),
        "stderr: {}",
        text(&out.stderr)
    );
    let err = text(&out.stderr);
    assert!(err.contains("plan_lost"), "{err}");
    assert!(err.contains("not trusted"), "{err}");
    assert!(!err.contains("the apply"), "{err}");
}

// ---------------------------------------------------------------------
// `shoephone run` and `shoephone recipes`
// ---------------------------------------------------------------------

use std::sync::{Arc, Mutex};

/// An invented recipe, as in the design's example.
const RECIPE: &str = "dns-record-delete";

/// A parameter value the tests treat as something an agent must not echo.
/// No output of the binary may contain it.
const PRIVATE: &str = "PARAMVALUE123";

/// Every request a stand-in daemon received: the request line without its
/// version, and the body.
type Seen = Arc<Mutex<Vec<(String, String)>>>;

/// A stand-in daemon that records every request (`"METHOD path"`, then the
/// body) and answers with whatever `answer` returns for the request line.
fn stub_daemon(answer: impl Fn(&str) -> (u16, String) + Send + 'static) -> (String, Seen) {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for sock in listener.incoming() {
            let mut sock = sock.unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let (line, body) = loop {
                let n = sock.read(&mut buf).unwrap();
                raw.extend_from_slice(&buf[..n]);
                let t = String::from_utf8_lossy(&raw).into_owned();
                if let Some(end) = t.find("\r\n\r\n") {
                    let len = t[..end]
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length: ")
                                .and_then(|v| v.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    if raw.len() >= end + 4 + len || n == 0 {
                        let line = t.lines().next().unwrap_or_default();
                        let line = line.trim_end_matches(" HTTP/1.1").to_owned();
                        break (line, t[end + 4..].to_owned());
                    }
                }
            };
            let (status, reply) = answer(&line);
            log.lock().unwrap().push((line, body));
            let _ = write!(
                sock,
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            );
        }
    });
    (base, seen)
}

/// A daemon from before recipes: it has no route for `/api/run` or
/// `/api/recipes` and answers them the way the web framework answers any
/// path it does not know, 404 with an empty body. `/api/status` works.
fn daemon_without_recipe_routes() -> (String, Seen) {
    stub_daemon(|line| match line {
        "GET /api/status" => (
            200,
            json!({
                "version": "0.0.1", "hosts": ["web01"], "devices": ["key"],
                "windows": [], "ca_fingerprint": "SHA256:x",
            })
            .to_string(),
        ),
        _ => (404, String::new()),
    })
}

/// `shoephone run` with the two test parameters, in a scratch directory.
fn run_args<'a>(base: &'a str, extra: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec![
        "run",
        RECIPE,
        "--param",
        "name=PARAMVALUE123",
        "--param",
        "type=A",
        "--reason",
        "cli test: remove a stale record",
        "--daemon",
        base,
    ];
    args.extend_from_slice(extra);
    args
}

/// No output of the binary repeats a parameter value.
fn assert_no_value(out: &Output) {
    assert!(
        !text(&out.stdout).contains(PRIVATE),
        "stdout repeats a value"
    );
    assert!(
        !text(&out.stderr).contains(PRIVATE),
        "stderr repeats a value: {}",
        text(&out.stderr)
    );
}

/// The whole of stdout as one JSON document.
fn one_document(out: &Output) -> serde_json::Value {
    let stdout = text(&out.stdout);
    assert_eq!(stdout.lines().count(), 1, "stdout: {stdout}");
    serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("not JSON ({e}): {stdout}"))
}

/// What the test, playing the recipe's runner and the approver, does with
/// the job the binary files.
enum Play {
    /// Submit, approve, claim, then finish with this body (the id is added).
    Finish(serde_json::Value),
    /// Refuse it before the approver is asked, with this body.
    Refuse(serde_json::Value),
    /// Submit, then the approver declines.
    Decline,
}

/// Run the binary's `run` against a real daemon that has the recipe
/// configured and listed. Returns the binary's output and the parameters
/// text the runner was handed.
fn run_against_daemon(name: &str, extra: &'static [&'static str], play: Play) -> (Output, String) {
    let dir = scratch(name);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let key = common::runner_key();
        let ca_key = dir.join("user_ca");
        shoephone::ca::UserCa::generate("test CA")
            .unwrap()
            .write_openssh_file(&ca_key)
            .unwrap();
        let mut config =
            common::test_config(&dir, &ca_key, None, &[("net", "r1")], &[("r1", &key)]);
        config.recipes.insert(
            RECIPE.to_owned(),
            shoephone::config::RecipeConfig {
                runner: "r1".to_owned(),
                parallel: false,
            },
        );
        let (client, _d) = common::start_config(config).await;
        let base = client.base().to_owned();
        let hex = |c: char| c.to_string().repeat(64);

        let (b, k) = (base.clone(), key.clone());
        let definition = hex('d');
        let listed = common::blocking(move || {
            common::runner_post(
                &b,
                &k,
                "r1",
                "/api/runner/recipes",
                &json!({ "recipes": [{
                    "name": RECIPE,
                    "description": "Delete one DNS record in the example zone",
                    "definition": definition,
                    "timeout_minutes": 2,
                    "params": [
                        { "name": "name", "type": "string", "pattern": "^[A-Za-z0-9-]{1,40}$" },
                        { "name": "type", "type": "string", "one_of": ["A", "AAAA", "CNAME", "TXT"] },
                    ],
                }] }),
                None,
            )
        })
        .await;
        assert_eq!(listed.http, 200, "{}", text(&listed.body));

        let mut child = shoephone(&run_args(&base, extra), &dir).spawn().unwrap();
        let client = Arc::new(client);
        let c = client.clone();
        let filed = common::blocking(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(20);
            loop {
                if let Some(job) = c.status().unwrap().job {
                    return Some((job.id, child));
                }
                if child.try_wait().unwrap().is_some() || std::time::Instant::now() > deadline {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        })
        .await;
        let Some((id, child)) = filed else {
            panic!("the binary never filed a job");
        };

        let (b, k) = (base.clone(), key.clone());
        let post = move |path: &'static str, body: serde_json::Value, job: Option<u64>| {
            let (b, k) = (b.clone(), k.clone());
            async move {
                let reply =
                    common::blocking(move || common::runner_post(&b, &k, "r1", path, &body, job))
                        .await;
                assert_eq!(reply.http, 200, "{path}: {}", text(&reply.body));
                reply.json()
            }
        };
        let agent_post = |path: &'static str, body: serde_json::Value| {
            let url = format!("{base}{path}");
            common::blocking(move || {
                ureq::post(url).send_json(body).unwrap();
            })
        };
        let polled = post("/api/runner/poll", json!({}), None).await;
        assert_eq!(polled["id"], id);
        assert_eq!(polled["kind"], "recipe");
        let params = polled["params"].as_str().unwrap().to_owned();

        let args: Vec<String> = ["--name", PRIVATE, "--type", "A"]
            .iter()
            .map(|a| (*a).to_owned())
            .collect();
        let scope = json!({
            "kind": "recipe", "recipe": RECIPE, "definition": hex('d'),
            "args": shoephone::runner::recipe::args_digest(&args),
            "tree": null, "runner_nonce": hex('e'),
        });
        let display = json!({ "recipe": {
            "description": "Delete one DNS record in the example zone",
            "args": args, "secrets": ["dns-zone-token"],
        } });
        let submit = json!({ "id": id, "scope": scope, "display": display });
        match play {
            Play::Refuse(mut body) => {
                body["id"] = json!(id);
                post("/api/runner/refuse", body, Some(id)).await;
            }
            Play::Decline => {
                post("/api/runner/submit", submit, Some(id)).await;
                agent_post("/api/decline", json!({ "id": id })).await;
            }
            Play::Finish(mut body) => {
                post("/api/runner/submit", submit, Some(id)).await;
                agent_post("/api/test/approve_job", json!({ "id": id })).await;
                post("/api/runner/claim", json!({ "id": id }), Some(id)).await;
                body["id"] = json!(id);
                post("/api/runner/finish", body, Some(id)).await;
            }
        }
        let out = common::blocking(move || child.wait_with_output().unwrap()).await;
        assert_no_value(&out);
        (out, params)
    })
}

fn ran() -> Play {
    Play::Finish(json!({
        "result": "ran",
        "run": { "exit_status": 0, "duration_ms": 1250, "fields": { "record_id": "0a1b2c3d" } },
    }))
}

#[test]
fn run_exits_0_on_ran_and_json_is_one_document_with_the_fields() {
    let (out, params) = run_against_daemon("run-ran-json", &["--json"], ran());
    assert_eq!(out.status.code(), Some(0), "stderr: {}", text(&out.stderr));
    // The runner got exactly what `--param` gave, one line each, in order.
    assert_eq!(params, "name=PARAMVALUE123\ntype=A\n");
    let v = one_document(&out);
    assert_eq!(
        v,
        json!({
            "result": {
                "id": v["result"]["id"],
                "recipe": RECIPE,
                "kind": "recipe",
                "outcome": "ran",
                "category": null,
                "parameters": [],
                "exit_status": 0,
                "duration_ms": 1250,
                "fields": { "record_id": "0a1b2c3d" },
            },
            "empty": false,
        })
    );
    assert!(v["result"]["id"].is_u64());
    // The match code is a diagnostic: on stderr, and not in the document.
    assert!(text(&out.stderr).contains("match code"));
}

#[test]
fn run_prints_the_outcome_and_the_fields_as_text() {
    let (out, _) = run_against_daemon("run-ran-text", &[], ran());
    assert_eq!(out.status.code(), Some(0), "stderr: {}", text(&out.stderr));
    let stdout = text(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 3, "{stdout}");
    assert!(lines[0].starts_with("match code: "), "{stdout}");
    assert_eq!(lines[1], format!("ran: {RECIPE}"));
    assert_eq!(lines[2], "record_id=0a1b2c3d");
}

#[test]
fn run_exits_103_when_the_command_fails() {
    let (out, _) = run_against_daemon(
        "run-failed",
        &["--json"],
        Play::Finish(json!({
            "result": "recipe_failed",
            "failure": { "category": "exit_status", "addresses": [], "detail": "3" },
            "run": { "exit_status": 3, "duration_ms": 9, "fields": {} },
        })),
    );
    assert_eq!(
        out.status.code(),
        Some(103),
        "stderr: {}",
        text(&out.stderr)
    );
    let v = one_document(&out);
    let r = &v["result"];
    assert_eq!(r["outcome"], "recipe_failed");
    assert_eq!(r["category"], "exit_status");
    assert_eq!(r["exit_status"], 3);
    assert_eq!(r["duration_ms"], 9);
    assert_eq!(r["fields"], json!({}));
    assert_eq!(v["empty"], false);
    assert!(
        text(&out.stderr).contains("exited 3"),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn run_exits_12_on_a_decline() {
    let (out, _) = run_against_daemon("run-declined", &["--json"], Play::Decline);
    assert_eq!(out.status.code(), Some(12), "stderr: {}", text(&out.stderr));
    let v = one_document(&out);
    assert_eq!(v["result"]["outcome"], "declined");
    assert_eq!(v["result"]["exit_status"], json!(null));
    assert_eq!(v["result"]["duration_ms"], json!(null));
    assert!(text(&out.stderr).contains("do not retry"));
}

#[test]
fn a_refused_parameter_exits_30_and_names_the_parameter_not_the_value() {
    let (out, _) = run_against_daemon(
        "run-refused",
        &["--json"],
        Play::Refuse(json!({
            "result": "refused",
            "failure": { "category": "param_constraint", "addresses": ["name"], "detail": null },
        })),
    );
    assert_eq!(out.status.code(), Some(30), "stderr: {}", text(&out.stderr));
    let v = one_document(&out);
    assert_eq!(v["result"]["outcome"], "refused");
    assert_eq!(v["result"]["category"], "param_constraint");
    assert_eq!(v["result"]["parameters"], json!(["name"]));
    let err = text(&out.stderr);
    assert!(err.contains("param_constraint"), "{err}");
    assert!(err.contains("parameter name"), "{err}");
}

#[test]
fn a_run_the_runner_could_not_prepare_exits_100() {
    let (out, _) = run_against_daemon(
        "run-plan-failed",
        &[],
        Play::Refuse(json!({
            "result": "plan_failed",
            "failure": { "category": "sandbox_unavailable", "addresses": [], "detail": null },
        })),
    );
    assert_eq!(
        out.status.code(),
        Some(100),
        "stderr: {}",
        text(&out.stderr)
    );
    assert!(text(&out.stderr).contains("sandbox_unavailable"));
    // Only the match code reaches stdout when nothing ran.
    assert_eq!(text(&out.stdout).lines().count(), 1);
}

/// `run` against a scripted daemon whose job ends as `done` says.
fn run_scripted(name: &str, done: serde_json::Value) -> Output {
    let mut done = done;
    done["id"] = json!(7);
    done["state"] = json!("done");
    if done.get("project").is_none() {
        done["project"] = json!(RECIPE);
    }
    if done.get("kind").is_none() {
        done["kind"] = json!("recipe");
    }
    let base = scripted_daemon(vec![(200, done)]);
    let out = shoephone(&run_args(&base, &["--json"]), &scratch(name))
        .output()
        .unwrap();
    assert_no_value(&out);
    out
}

#[test]
fn run_maps_each_outcome_to_its_exit_code() {
    let failure = |category: &str| json!({ "category": category, "addresses": [], "detail": null });
    for (name, done, code) in [
        ("timed-out", json!({ "result": "timed_out" }), 12),
        ("killed", json!({ "result": "killed" }), 12),
        ("unknown", json!({ "result": "outcome_unknown" }), 102),
        (
            "ran-long",
            json!({ "result": "recipe_failed", "failure": failure("timeout"),
                    "run": { "duration_ms": 120000, "fields": {} } }),
            103,
        ),
        (
            "changed",
            json!({ "result": "recipe_failed", "failure": failure("recipe_changed") }),
            103,
        ),
        ("novel", json!({ "result": "something_new" }), 22),
        // A job of another kind where a recipe was filed is not believed,
        // even when its result is one a recipe can have.
        (
            "wrong-kind",
            json!({ "result": "ran", "kind": "apply" }),
            22,
        ),
    ] {
        let out = run_scripted(&format!("run-outcome-{name}"), done);
        assert_eq!(
            out.status.code(),
            Some(code),
            "{name}: {}",
            text(&out.stderr)
        );
        let v = one_document(&out);
        assert_eq!(v["empty"], false, "{name}");
        assert_eq!(v["result"]["recipe"], RECIPE, "{name}");
    }
}

#[test]
fn an_exit_status_only_in_the_failure_still_reaches_the_document() {
    let out = run_scripted(
        "run-detail-status",
        json!({
            "result": "recipe_failed",
            "failure": { "category": "exit_status", "addresses": [], "detail": "17" },
        }),
    );
    assert_eq!(out.status.code(), Some(103));
    assert_eq!(one_document(&out)["result"]["exit_status"], 17);
}

#[test]
fn a_recipe_job_the_daemon_forgot_exits_22_or_102() {
    for (state, code) in [("working", 22), ("approved", 102), ("claimed", 102)] {
        let base = scripted_daemon(vec![job_state("recipe", state), forgotten()]);
        let out = shoephone(
            &run_args(&base, &[]),
            &scratch(&format!("run-forgot-{state}")),
        )
        .output()
        .unwrap();
        assert_eq!(
            out.status.code(),
            Some(code),
            "{state}: {}",
            text(&out.stderr)
        );
        assert_no_value(&out);
    }
}

#[test]
fn run_without_a_reason_is_refused_before_any_request_is_sent() {
    let (base, seen) = stub_daemon(|_| (500, String::new()));
    let dir = scratch("run-no-reason");
    for reason in [&[][..], &["--reason", "   "][..]] {
        let mut args = vec![
            "run",
            RECIPE,
            "--param",
            "name=PARAMVALUE123",
            "--daemon",
            &base,
        ];
        args.extend_from_slice(reason);
        let out = shoephone(&args, &dir).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "stderr: {}", text(&out.stderr));
        assert!(text(&out.stderr).contains("--reason is required"));
        assert!(out.stdout.is_empty());
        assert_no_value(&out);
    }
    assert!(
        seen.lock().unwrap().is_empty(),
        "a request was sent: {:?}",
        seen.lock().unwrap()
    );
}

#[test]
fn a_malformed_param_is_a_usage_error_that_repeats_no_value() {
    let (base, seen) = stub_daemon(|_| (500, String::new()));
    let dir = scratch("run-bad-param");
    for (what, params) in [
        ("no equals sign", &["--param", "PARAMVALUE123"][..]),
        ("an empty name", &["--param", "=PARAMVALUE123"][..]),
        (
            "a name that is no name",
            &["--param", "PARAMVALUE123=x"][..],
        ),
        (
            "a line break in the value",
            &["--param", "name=PARAMVALUE123\ntype=A"][..],
        ),
        (
            "a name given twice",
            &["--param", "name=PARAMVALUE123", "--param", "name=other"][..],
        ),
        ("a parameter with no flag", &["name=PARAMVALUE123"][..]),
    ] {
        let mut args = vec!["run", RECIPE, "--reason", "r", "--daemon", &base, "--json"];
        args.extend_from_slice(params);
        let out = shoephone(&args, &dir).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{what}: {}", text(&out.stderr));
        assert!(out.stdout.is_empty(), "{what}");
        assert_no_value(&out);
    }
    // The recipe's name is checked the same way, and not repeated either.
    let out = shoephone(
        &[
            "run",
            "name=PARAMVALUE123",
            "--reason",
            "r",
            "--daemon",
            &base,
        ],
        &dir,
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_no_value(&out);
    let out = shoephone(&["run", "--reason", "r", "--daemon", &base], &dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("run needs a recipe"));
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn parameters_over_the_limit_exit_30_before_any_request() {
    let (base, seen) = stub_daemon(|_| (500, String::new()));
    let big = format!("name={}", "x".repeat(16 * 1024));
    let out = shoephone(
        &[
            "run", RECIPE, "--reason", "r", "--daemon", &base, "--param", &big,
        ],
        &scratch("run-big-params"),
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(30), "stderr: {}", text(&out.stderr));
    assert!(text(&out.stderr).contains("params_too_large"));
    assert!(!text(&out.stderr).contains("xxxx"));
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn run_sends_the_recipe_the_parameters_and_the_reason_and_nothing_else_first() {
    let (base, seen) = stub_daemon(|line| match line {
        "POST /api/run" => (
            409,
            json!({ "code": "busy", "error": "another request is pending" }).to_string(),
        ),
        _ => (500, String::new()),
    });
    let out = shoephone(&run_args(&base, &[]), &scratch("run-body"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(20), "stderr: {}", text(&out.stderr));
    assert_no_value(&out);
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].0, "POST /api/run");
    let body: serde_json::Value = serde_json::from_str(&seen[0].1).unwrap();
    assert_eq!(body["recipe"], RECIPE);
    assert_eq!(body["params"], "name=PARAMVALUE123\ntype=A\n");
    assert_eq!(body["reason"], "cli test: remove a stale record");
}

#[test]
fn each_refusal_of_a_recipe_request_has_its_exit_code() {
    for (code, http, until, exit) in [
        ("unknown_recipe", 400, None, 30),
        ("params_too_large", 413, None, 30),
        ("reason_required", 400, None, 30),
        ("recipe_unavailable", 409, None, 3),
        ("recipe_timeout_too_long", 409, None, 3),
        ("busy", 409, None, 20),
        ("cooldown", 429, Some(4_000_000_000u64), 23),
        ("rate_capped", 429, Some(4_000_000_000u64), 23),
        ("internal", 500, None, 22),
    ] {
        let reply = json!({ "code": code, "error": "refused for the test", "until": until });
        let (base, seen) = stub_daemon(move |_| (http, reply.to_string()));
        let out = shoephone(
            &run_args(&base, &["--json"]),
            &scratch(&format!("run-refusal-{code}")),
        )
        .output()
        .unwrap();
        assert_eq!(
            out.status.code(),
            Some(exit),
            "{code}: {}",
            text(&out.stderr)
        );
        assert!(text(&out.stderr).contains(code), "{code}");
        assert!(out.stdout.is_empty(), "{code}");
        assert_no_value(&out);
        // One request, and no poll after a refusal.
        assert_eq!(seen.lock().unwrap().len(), 1, "{code}");
    }
}

#[test]
fn a_daemon_with_no_recipes_table_refuses_cleanly() {
    let dir = scratch("run-inert");
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let key = common::runner_key();
        let (client, _d) = common::start_runners(&dir, &[("net", "r1")], &[("r1", &key)]).await;
        let base = client.base().to_owned();
        let (b, d) = (base.clone(), dir.clone());
        let (run, list, list_json) = common::blocking(move || {
            (
                shoephone(&run_args(&b, &[]), &d).output().unwrap(),
                shoephone(&["recipes", "--daemon", &b], &d)
                    .output()
                    .unwrap(),
                shoephone(&["recipes", "--json", "--daemon", &b], &d)
                    .output()
                    .unwrap(),
            )
        })
        .await;
        assert_eq!(run.status.code(), Some(30), "stderr: {}", text(&run.stderr));
        assert!(text(&run.stderr).contains("unknown_recipe"));
        assert!(run.stdout.is_empty());
        assert_no_value(&run);
        // Nothing was queued.
        let client = Arc::new(client);
        let c = client.clone();
        assert!(
            common::blocking(move || c.status().unwrap().job)
                .await
                .is_none()
        );

        assert_eq!(
            list.status.code(),
            Some(1),
            "stderr: {}",
            text(&list.stderr)
        );
        assert!(list.stdout.is_empty());
        assert_eq!(list_json.status.code(), Some(1));
        assert_eq!(
            one_document(&list_json),
            json!({ "result": null, "empty": true, "reason": "no recipe can be asked for now" })
        );
    });
}

#[test]
fn a_daemon_that_does_not_know_recipes_gets_a_clear_message_and_exit_3() {
    let (base, seen) = daemon_without_recipe_routes();
    let dir = scratch("run-old-daemon");
    for args in [
        run_args(&base, &[]),
        run_args(&base, &["--json"]),
        vec!["recipes", "--daemon", &base],
        vec!["recipes", "--json", "--daemon", &base],
    ] {
        let out = shoephone(&args, &dir).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(3),
            "{args:?}: {}",
            text(&out.stderr)
        );
        let err = text(&out.stderr);
        assert!(err.contains("does not serve recipes"), "{err}");
        assert!(err.contains("404"), "{err}");
        assert!(out.stdout.is_empty());
        assert_no_value(&out);
    }
    // Each call was one request: no retry and no poll.
    let lines: Vec<String> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|(l, _)| l.clone())
        .collect();
    assert_eq!(
        lines,
        [
            "POST /api/run",
            "POST /api/run",
            "GET /api/recipes",
            "GET /api/recipes"
        ]
    );
    // An existing verb against the same daemon works as before.
    let out = shoephone(&["status", "--daemon", &base], &dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "stderr: {}", text(&out.stderr));
    assert_eq!(text(&out.stdout), "no open windows\n");
}

/// What `GET /api/recipes` answers in the two tests below.
fn listed_recipes() -> serde_json::Value {
    json!({ "recipes": [
        {
            "name": "backup-snapshot",
            "description": "Take one snapshot of the example volume",
            "params": [],
            "definition": "a".repeat(64),
            "timeout_minutes": 30,
            "parallel": true,
        },
        {
            "name": RECIPE,
            "description": "Delete one DNS record in the example zone",
            "params": [
                { "name": "name", "type": "string", "pattern": "^[a-z0-9-]{1,40}$",
                  "integer": false, "allow_leading_dash": false },
                { "name": "type", "type": "string", "one_of": ["A", "AAAA"],
                  "integer": false, "allow_leading_dash": false },
                { "name": "ttl", "type": "number", "min": 60.0, "max": 86400.0,
                  "integer": true, "allow_leading_dash": false },
                { "name": "force", "type": "bool", "integer": false, "allow_leading_dash": false },
            ],
            "definition": "d".repeat(64),
            "timeout_minutes": 2,
            "parallel": false,
        },
    ] })
}

#[test]
fn recipes_lists_names_descriptions_and_parameters() {
    let (base, seen) = stub_daemon(|_| (200, listed_recipes().to_string()));
    let out = shoephone(&["recipes", "--daemon", &base], &scratch("recipes-text"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "stderr: {}", text(&out.stderr));
    assert_eq!(
        text(&out.stdout),
        "backup-snapshot: Take one snapshot of the example volume (up to 30 min)\n\
         dns-record-delete: Delete one DNS record in the example zone (up to 2 min)\n\
         \x20 --param name=<a string matching ^[a-z0-9-]{1,40}$>\n\
         \x20 --param type=<one of: A, AAAA>\n\
         \x20 --param ttl=<a whole number, 60 to 86400>\n\
         \x20 --param force=<true or false>\n"
    );
    assert_eq!(seen.lock().unwrap()[0].0, "GET /api/recipes");
}

#[test]
fn recipes_json_is_one_document_in_the_documented_shape() {
    let (base, _seen) = stub_daemon(|_| (200, listed_recipes().to_string()));
    let out = shoephone(
        &["recipes", "--json", "--daemon", &base],
        &scratch("recipes-json"),
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "stderr: {}", text(&out.stderr));
    let v = one_document(&out);
    assert_eq!(v["empty"], false);
    let recipes = v["result"]["recipes"].as_array().unwrap();
    assert_eq!(recipes.len(), 2);
    assert_eq!(
        recipes[0],
        json!({
            "name": "backup-snapshot",
            "description": "Take one snapshot of the example volume",
            "params": [],
            "timeout_minutes": 30,
            "parallel": true,
            "definition": "a".repeat(64),
        })
    );
    // Every key of a parameter is always there; what is not set is null.
    assert_eq!(
        recipes[1]["params"][0],
        json!({
            "name": "name", "type": "string", "pattern": "^[a-z0-9-]{1,40}$",
            "one_of": null, "max_len": null, "min": null, "max": null,
            "integer": false, "allow_leading_dash": false,
        })
    );
    assert_eq!(recipes[1]["params"][1]["one_of"], json!(["A", "AAAA"]));
    assert_eq!(recipes[1]["params"][2]["min"], 60.0);
    assert_eq!(recipes[1]["params"][2]["integer"], true);
    assert_eq!(recipes[1]["params"][3]["type"], "bool");
}

#[test]
fn text_from_the_daemon_cannot_move_the_cursor() {
    let mut listed = listed_recipes();
    listed["recipes"][0]["description"] = json!("gone\u{1b}[2Jand\u{202e}back");
    let (base, _seen) = stub_daemon(move |_| (200, listed.to_string()));
    let out = shoephone(&["recipes", "--daemon", &base], &scratch("recipes-hostile"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = text(&out.stdout);
    assert!(stdout.contains("gone?[2Jand?back"), "{stdout}");
    assert!(!stdout.contains('\u{1b}'));
}

#[test]
fn skill_shows_the_recipe_verbs_and_exit_103() {
    let out = shoephone(&["--skill"], &scratch("skill-recipes"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let skill = text(&out.stdout);
    for needle in [
        "shoephone run <recipe>",
        "shoephone recipes",
        "--param name=value",
        "| 103 |",
        "recipe_failed",
        "recipe_unavailable",
        "param_constraint",
        "\"fields\"",
    ] {
        assert!(skill.contains(needle), "SKILL.md lacks {needle:?}");
    }
}

#[test]
fn param_with_an_equals_sign_is_the_same_as_param_with_a_space() {
    let (base, seen) = stub_daemon(|line| match line {
        "POST /api/run" => (
            409,
            json!({ "code": "busy", "error": "another request is pending" }).to_string(),
        ),
        _ => (500, String::new()),
    });
    let out = shoephone(
        &[
            "run",
            RECIPE,
            "--param=name=PARAMVALUE123",
            "--param",
            "type=A",
            "--param=note=",
            "--reason",
            "r",
            "--daemon",
            &base,
        ],
        &scratch("run-param-equals"),
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(20), "stderr: {}", text(&out.stderr));
    assert_no_value(&out);
    let seen = seen.lock().unwrap();
    let body: serde_json::Value = serde_json::from_str(&seen[0].1).unwrap();
    assert_eq!(body["params"], "name=PARAMVALUE123\ntype=A\nnote=\n");
}

#[test]
fn a_malformed_param_written_with_an_equals_sign_repeats_no_value() {
    let (base, seen) = stub_daemon(|_| (500, String::new()));
    let dir = scratch("run-param-equals-bad");
    for param in [
        "--param=PARAMVALUE123",
        "--param=",
        "--param==PARAMVALUE123",
    ] {
        let out = shoephone(
            &["run", RECIPE, "--reason", "r", "--daemon", &base, param],
            &dir,
        )
        .output()
        .unwrap();
        assert_eq!(out.status.code(), Some(2), "{param}: {}", text(&out.stderr));
        assert!(text(&out.stderr).contains("--param number 1"), "{param}");
        assert_no_value(&out);
    }
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn an_unknown_flag_is_named_without_what_follows_its_equals_sign() {
    let dir = scratch("unknown-flag");
    for flag in [
        "--params=name=PARAMVALUE123",
        "--token=PARAMVALUE123",
        "--bogus=\u{1b}[2JPARAMVALUE123",
    ] {
        let out = shoephone(&["status", flag], &dir).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{flag}");
        let err = text(&out.stderr);
        let name = flag.split('=').next().unwrap();
        assert_eq!(
            err,
            format!("shoephone: unknown flag {name}; try --skill\n")
        );
        assert_no_value(&out);
    }
    // A flag with no `=` is named whole, as before.
    let out = shoephone(&["status", "--bogus"], &dir).output().unwrap();
    assert_eq!(
        text(&out.stderr),
        "shoephone: unknown flag --bogus; try --skill\n"
    );
}

#[test]
fn a_refusal_and_a_match_code_from_the_daemon_cannot_move_the_cursor() {
    // The refusal's text and code, on the path every verb's failure takes.
    let (base, _seen) = stub_daemon(|_| {
        (
            400,
            json!({ "code": "bad\u{1b}[2J", "error": "gone\u{1b}[1Aand\u{202e}back" }).to_string(),
        )
    });
    for args in [run_args(&base, &[]), vec!["status", "--daemon", &base]] {
        let out = shoephone(&args, &scratch("hostile-refusal"))
            .output()
            .unwrap();
        let err = text(&out.stderr);
        assert!(
            err.contains("gone?[1Aand?back (bad?[2J)"),
            "{args:?}: {err}"
        );
        assert!(
            !err.contains('\u{1b}') && !err.contains('\u{202e}'),
            "{err}"
        );
    }
    // The match code, on stderr and on stdout, and an outcome the CLI does
    // not know, printed beside a failure's category.
    use std::sync::atomic::{AtomicBool, Ordering};
    let filed = AtomicBool::new(false);
    let (base, _seen) = stub_daemon(move |line| {
        if line == "POST /api/run" && !filed.swap(true, Ordering::SeqCst) {
            return (
                200,
                json!({ "id": 7, "match_code": "AB\u{1b}[2J-CD", "expires": 0 }).to_string(),
            );
        }
        (
            200,
            json!({
                "id": 7, "project": RECIPE, "kind": "recipe", "state": "done",
                "result": "ran\u{1b}[2J\u{202e}",
                "failure": { "category": "exit_status", "addresses": [], "detail": "1" },
            })
            .to_string(),
        )
    });
    let out = shoephone(&run_args(&base, &[]), &scratch("hostile-job"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(22), "stderr: {}", text(&out.stderr));
    let (stdout, err) = (text(&out.stdout), text(&out.stderr));
    assert_eq!(stdout, "match code: AB?[2J-CD\n");
    assert!(err.contains("match code AB?[2J-CD"), "{err}");
    assert!(err.contains("shoephone: ran?[2J?: exit_status"), "{err}");
    for raw in ['\u{1b}', '\u{202e}'] {
        assert!(!stdout.contains(raw) && !err.contains(raw), "{err}");
    }
    assert_no_value(&out);
}

/// A server that records every request line and answers each with `reply`.
fn answering(reply: String) -> (String, Arc<Mutex<Vec<String>>>) {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for sock in listener.incoming() {
            let mut sock = sock.unwrap();
            let mut buf = [0u8; 8192];
            let n = sock.read(&mut buf).unwrap();
            let head = String::from_utf8_lossy(&buf[..n]).into_owned();
            log.lock()
                .unwrap()
                .push(head.lines().next().unwrap_or_default().to_owned());
            let _ = sock.write_all(reply.as_bytes());
        }
    });
    (base, seen)
}

/// Neither client goes where a daemon sends it (final security review, F4):
/// a redirect is an error that names the status and no more of the address
/// than its scheme and host.
#[test]
fn neither_client_follows_a_redirect() {
    let (elsewhere, followed) =
        answering("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_owned());
    let port = elsewhere.rsplit(':').next().unwrap().to_owned();
    for status in [301, 302, 303, 307, 308] {
        let location = format!("http://user:pw@127.0.0.1:{port}/private-path?token=t0ken");
        let (base, _) = answering(format!(
            "HTTP/1.1 {status} X\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ));
        let cli = Client::new(&base);
        let key = runner_auth_key();
        let runner = RunnerClient::new(&base, "r1", key).unwrap();
        let said = [
            cli.status().map(drop).unwrap_err(),
            cli.kill("web01").unwrap_err(),
            runner.poll().map(drop).unwrap_err(),
            runner.job(1).map(drop).unwrap_err(),
            runner.archive(1).map(drop).unwrap_err(),
        ];
        for e in said {
            assert_eq!(e.status(), Status::Precondition, "{e}");
            let e = e.to_string();
            assert!(e.contains(&status.to_string()), "{e}");
            assert!(e.contains("http://127.0.0.1,"), "{e}");
            assert!(e.contains("final address"), "{e}");
            for private in ["pw", "private-path", "t0ken", port.as_str()] {
                assert!(!e.contains(private), "{e}");
            }
        }
    }
    assert!(followed.lock().unwrap().is_empty());
}

fn runner_auth_key() -> ssh_key::PrivateKey {
    ssh_key::PrivateKey::random(&mut ssh_key::rand_core::OsRng, ssh_key::Algorithm::Ed25519)
        .unwrap()
}
