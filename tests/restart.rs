// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! What a restarted daemon takes up again, and what it does not. A restart
//! here is a second daemon started on the first one's state directory.

mod common;

use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use shoephone::api::{ApplyBody, RequestBody, TrustBody};
use shoephone::ca::UserCaFiles as _;
use shoephone::client::{Client, Error};
use shoephone::config::{AttestServiceConfig, Config, RecipeConfig};
use shoephone::file_storage::FileStorage;
use shoephone::host::{Duration, Host, Instant, Secrets, SystemTime};
use shoephone::job::JobEvent;
use shoephone::notify::{NotifyConfig, PushRequest};
use shoephone::runner_auth::{RUNNER_HEADER, SIGNATURE_HEADER, canonical, sign};
use shoephone::scope::args_digest;
use shoephone::server::Daemon;
use shoephone::store::EnrollCode;
use shoephone::store::LedgerEntry;
use shoephone::store::sha256_hex;
use ssh_key::PrivateKey;

use common::softkey::SoftKey;
use common::*;

const ARCHIVE: &[u8] = b"not really a tar";

/// A state directory with one project, `net`, served by runner `r1`, and the
/// daemon that is running on it now.
struct Rig {
    dir: std::path::PathBuf,
    key: PrivateKey,
    client: Arc<Client>,
}

impl Rig {
    async fn new(name: &str) -> Rig {
        let dir = scratch(name);
        let key = runner_key();
        let (client, _d) = start_runners(&dir, &[("net", "r1")], &[("r1", &key)]).await;
        Rig {
            dir,
            key,
            client: Arc::new(client),
        }
    }

    /// Start another daemon on the same directory, with `project` served by
    /// `runner`, and talk to that one from here on.
    async fn restart_as(&mut self, project: &str, runner: &str) {
        let ca = self.dir.join("user_ca");
        let (client, _d) = start_everything(
            &self.dir,
            &ca,
            None,
            &[(project, runner)],
            &[(runner, &self.key)],
        )
        .await;
        self.client = Arc::new(client);
    }

    async fn restart(&mut self) {
        self.restart_as("net", "r1").await;
    }

    async fn ask<T: Send + 'static>(&self, f: impl FnOnce(&Client) -> T + Send + 'static) -> T {
        let client = self.client.clone();
        blocking(move || f(&client)).await
    }

    async fn get(&self, path: &str) -> Value {
        let url = format!("{}{path}", self.client.base());
        blocking(move || {
            ureq::get(url)
                .call()
                .unwrap()
                .into_body()
                .with_config()
                .limit(64 * 1024 * 1024)
                .read_json()
                .unwrap()
        })
        .await
    }

    async fn runner(&self, path: &str, body: Value, job: Option<u64>) -> RunnerReply {
        let (base, key) = (self.client.base().to_owned(), self.key.clone());
        let path = path.to_owned();
        blocking(move || runner_post(&base, &key, "r1", &path, &body, job)).await
    }

    async fn file_trust(&self) -> u64 {
        let body = TrustBody {
            project: "net".into(),
            archive: STANDARD.encode(ARCHIVE),
            reason: "restart test: trust".into(),
            requester: "test".into(),
            context: None,
        };
        self.ask(move |c| c.trust(&body)).await.unwrap().id
    }

    /// Poll, then submit a trust scope whose diff is `diff`.
    async fn plan(&self, id: u64, diff: &str) {
        let polled = self.runner("/api/runner/poll", json!({}), None).await;
        assert_eq!(polled.json()["id"], id);
        let hex = |c: char| c.to_string().repeat(64);
        let scope = json!({
            "kind": "trust",
            "project": "net",
            "baseline": null,
            "candidate": hex('c'),
            "diff": sha256_hex(diff),
            "schema": hex('5'),
            "policy_version": 1,
            "files_changed": 1,
            "lines_added": 1,
            "lines_removed": 0,
            "schema_changed": false,
        });
        let body = json!({ "id": id, "scope": scope, "display": { "diff": diff } });
        let reply = self.runner("/api/runner/submit", body, Some(id)).await;
        assert_eq!(reply.http, 200, "{}", String::from_utf8_lossy(&reply.body));
    }

    async fn claim(&self, id: u64) -> RunnerReply {
        self.runner("/api/runner/claim", json!({ "id": id }), Some(id))
            .await
    }

    /// The code a new SSH request is refused with, or `filed`.
    async fn ssh_request(&self) -> String {
        let key = std::fs::read_to_string(self.dir.join("user_ca.pub"))
            .unwrap_or_else(|_| self.key.public_key().to_openssh().unwrap());
        let body = RequestBody {
            host: "web01".into(),
            public_key: key.trim().to_owned(),
            requester: "test".into(),
            reason: "restart test: admin".into(),
            context: None,
            window_minutes: None,
        };
        match self.ask(move |c| c.request(&body)).await {
            Ok(_) => "filed".to_owned(),
            Err(Error::Daemon { reply, .. }) => reply.code,
            Err(e) => panic!("{e}"),
        }
    }

    /// The job's state, or `gone`.
    async fn job_state(&self, id: u64) -> String {
        match self.ask(move |c| c.job(id)).await {
            Ok(status) => status.state,
            Err(Error::Daemon { reply, .. }) if reply.code == "no_such_job" => "gone".into(),
            Err(e) => panic!("{e}"),
        }
    }

    fn state_file(&self) -> Value {
        state_of(&self.dir)
    }

    fn write_state_file(&self, state: &Value) {
        put_state(&self.dir, state);
    }

    /// Drop the ledger lines of `kind`.
    fn forget_lines(&self, kind: &str) {
        forget_ledger_lines(&self.dir, kind);
    }
}

fn state_of(dir: &Path) -> Value {
    serde_json::from_str(&saved_state(dir).unwrap()).unwrap()
}

fn put_state(dir: &Path, state: &Value) {
    write_saved_state(dir, &state.to_string());
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_large_display_survives_a_restart() {
    let mut rig = Rig::new("restart-display").await;
    let id = rig.file_trust().await;
    let line = "+ a resource line that is added\n";
    // As much as a submit may carry, with room for the JSON around it.
    let diff = line.repeat((8 * 1024 * 1024 - 4096) / (line.len() + 1));
    rig.plan(id, &diff).await;
    assert!(
        rig.state_file().to_string().len() < 64 * 1024,
        "the text is not in the state"
    );
    rig.restart().await;
    let pending = rig.get("/api/pending").await;
    assert_eq!(pending["job"]["id"], id);
    assert!(pending["job"]["display"]["diff"] == diff.as_str());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queued_trust_keeps_its_archive() {
    let mut rig = Rig::new("restart-archive").await;
    let id = rig.file_trust().await;
    rig.restart().await;
    assert_eq!(rig.job_state(id).await, "queued");
    rig.runner("/api/runner/poll", json!({}), None).await;
    let (base, key) = (rig.client.base().to_owned(), rig.key.clone());
    let path = format!("/api/runner/archive/{id}");
    let reply = blocking(move || runner_call(&base, &key, "r1", "GET", &path, b"", Some(id))).await;
    assert_eq!((reply.http, reply.body.as_slice()), (200, ARCHIVE));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_job_holds_the_gate() {
    let mut rig = Rig::new("restart-gate").await;
    let id = rig.file_trust().await;
    rig.restart().await;
    assert_eq!(rig.job_state(id).await, "queued");
    assert_eq!(rig.ssh_request().await, "busy");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_job_whose_ledger_line_is_missing_is_dropped_and_frees_the_gate() {
    let mut rig = Rig::new("restart-no-line").await;
    let id = rig.file_trust().await;
    rig.forget_lines("trust_requested");
    rig.restart().await;
    assert_eq!(rig.job_state(id).await, "gone");
    assert_eq!(rig.ssh_request().await, "filed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_state_file_edited_to_approved_grants_nothing() {
    let mut rig = Rig::new("restart-edited").await;
    let id = rig.file_trust().await;
    rig.plan(id, "+ x\n").await;
    let mut state = rig.state_file();
    let job = &mut state["jobs"]["jobs"][0]["entry"]["job"];
    let scope = job["state"]["Waiting"]["scope"].clone();
    job["state"] = json!({ "Approved": { "scope": scope } });
    rig.write_state_file(&state);
    rig.restart().await;
    assert_eq!(rig.job_state(id).await, "gone");
    assert_ne!(rig.claim(id).await.http, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_project_moved_to_another_runner_drops_its_job() {
    let mut rig = Rig::new("restart-moved").await;
    let id = rig.file_trust().await;
    rig.restart_as("net", "r2").await;
    assert_eq!(rig.job_state(id).await, "gone");
    assert_eq!(rig.ssh_request().await, "filed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_saved_job_that_cannot_be_read_is_dropped_and_the_daemon_starts() {
    let mut rig = Rig::new("restart-unreadable").await;
    let id = rig.file_trust().await;
    let mut state = rig.state_file();
    state["jobs"]["jobs"][0]["entry"]["job"]["kind"] = json!({ "Unheard": {} });
    rig.write_state_file(&state);
    rig.restart().await;
    assert_eq!(rig.job_state(id).await, "gone");
    assert_eq!(rig.ssh_request().await, "filed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_job_whose_display_does_not_back_its_scope_is_dropped() {
    let mut rig = Rig::new("restart-display-changed").await;
    let id = rig.file_trust().await;
    rig.plan(id, "+ x\n").await;
    let other = json!({ "diff": "+ y\n" }).to_string();
    write_blob(&rig.dir, &format!("display-{id}"), other.as_bytes());
    rig.restart().await;
    assert_eq!(rig.job_state(id).await, "gone");
    assert!(rig.get("/api/pending").await["job"].is_null());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approved_job_is_claimed_after_a_restart() {
    let mut rig = Rig::new("restart-approved").await;
    let id = rig.file_trust().await;
    rig.plan(id, "+ x\n").await;
    let url = format!("{}/api/test/approve_job", rig.client.base());
    blocking(move || ureq::post(url).send_json(json!({ "id": id })).unwrap()).await;
    rig.restart().await;
    assert_eq!(rig.job_state(id).await, "approved");
    assert_eq!(rig.claim(id).await.http, 200);
    rig.restart().await;
    let body = json!({ "id": id, "result": "trusted" });
    let reply = rig.runner("/api/runner/finish", body, Some(id)).await;
    assert_eq!(reply.http, 200, "{}", String::from_utf8_lossy(&reply.body));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_apply_keeps_its_manifest_and_requester_notes() {
    let mut rig = Rig::new("restart-apply").await;
    let body = ApplyBody {
        project: "net".into(),
        manifest: r#"{"size":"small"}"#.into(),
        allow_destroy: false,
        reason: "restart test: apply".into(),
        requester: "test".into(),
        context: None,
    };
    let id = rig.ask(move |c| c.apply(&body)).await.unwrap().id;
    rig.restart().await;
    let polled = rig.runner("/api/runner/poll", json!({}), None).await.json();
    assert_eq!(polled["id"], id);
    assert_eq!(polled["manifest"], r#"{"size":"small"}"#);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_orphan_blob_is_removed_at_start() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("restart-orphan");
    let (_client, _d) = start_projects(&dir, &[("net", "r1")]).await;
    write_blob(&dir, "display-999", b"left behind");
    // What only files have: a directory someone opened up, and a write cut off.
    if !on_worker() {
        let blobs = dir.join("blobs");
        std::fs::set_permissions(&blobs, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(blobs.join("archive-998.tmp.123"), "half written").unwrap();
    }

    let (_client, _d) = start_reusing(&dir).await;
    assert_eq!(blob_files(&dir), [""; 0]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recipe_catalog_survives_a_restart_and_a_short_one_is_asked_for_again() {
    let dir = scratch("restart-catalog");
    let key = runner_key();
    let ca_key = dir.join("user_ca");
    shoephone::ca::UserCa::generate("test CA")
        .unwrap()
        .write_openssh_file(&ca_key)
        .unwrap();
    let config = |names: &[&str]| {
        let mut config = test_config(&dir, &ca_key, None, &[], &[("r1", &key)]);
        for name in names {
            config.recipes.insert(
                (*name).to_owned(),
                RecipeConfig {
                    runner: "r1".into(),
                    parallel: false,
                },
            );
        }
        config
    };
    let entry = json!({
        "name": "sweep",
        "description": "Sweep the floor",
        "definition": "d".repeat(64),
        "timeout_minutes": 2,
        "params": [],
    });
    let (client, _d) = start_config(config(&["sweep"])).await;
    let (base, k) = (client.base().to_owned(), key.clone());
    let body = json!({ "recipes": [entry] });
    let reply =
        blocking(move || runner_post(&base, &k, "r1", "/api/runner/recipes", &body, None)).await;
    assert_eq!(reply.http, 200, "{}", String::from_utf8_lossy(&reply.body));

    // The listed recipe stays listed. The runner is asked again only if the
    // configuration has given it a recipe since it sent the catalog.
    for (names, asked) in [(&["sweep"][..], false), (&["sweep", "mop"][..], true)] {
        let (client, _d) = start_config(config(names)).await;
        let listed: Vec<String> = {
            let url = format!("{}/api/recipes", client.base());
            let reply: Value = blocking(move || {
                ureq::get(url)
                    .call()
                    .unwrap()
                    .into_body()
                    .read_json()
                    .unwrap()
            })
            .await;
            reply["recipes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["name"].as_str().unwrap().to_owned())
                .collect()
        };
        assert_eq!(listed, ["sweep"]);
        assert_eq!(wants_catalog(client.base(), &key).await, asked, "{names:?}");
    }
}

/// Whether a poll's answer asks runner `r1` for its catalog.
async fn wants_catalog(base: &str, key: &PrivateKey) -> bool {
    let (url, key) = (format!("{base}/api/runner/poll"), key.clone());
    blocking(move || {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let nonce = format!(
            "catalog-{}",
            key.public_key().to_openssh().unwrap().len() + url.len()
        );
        let msg = canonical("POST", "/api/runner/poll", b"{}", None, ts, &nonce);
        let reply = ureq::post(&url)
            .header(RUNNER_HEADER, "r1")
            .header(SIGNATURE_HEADER, sign(&key, &msg).unwrap())
            .header("shoephone-runner-timestamp", ts.to_string())
            .header("shoephone-runner-nonce", &nonce)
            .send("{}")
            .unwrap();
        reply.headers().contains_key("shoephone-recipe-catalog")
    })
    .await
}

/// A trust job, planned and approved.
async fn approved_trust(rig: &Rig) -> u64 {
    let id = rig.file_trust().await;
    rig.plan(id, "+ x\n").await;
    let url = format!("{}/api/test/approve_job", rig.client.base());
    blocking(move || ureq::post(url).send_json(json!({ "id": id })).unwrap()).await;
    id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_claim_that_cannot_be_saved_is_refused_and_can_be_retried() {
    if skips_on_worker("plants a directory among the state files") {
        return;
    }
    let mut rig = Rig::new("claim-unsaved").await;
    let id = approved_trust(&rig).await;
    // An approval assertion of the kind the claim hands out, once.
    let mut state = rig.state_file();
    let approval = json!({
        "nonce": "n", "credential_id": "c", "authenticator_data": "a",
        "client_data_json": "j", "signature": "s",
    });
    state["approvals"][id.to_string()] = approval.clone();
    rig.write_state_file(&state);
    rig.restart().await;

    // A directory where the state file goes: nothing can be saved there.
    let path = rig.dir.join("state.json");
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir_all(path.join("in-the-way")).unwrap();
    let ledger = std::fs::read(rig.dir.join("ledger.jsonl")).unwrap();
    for _ in 0..2 {
        let reply = rig.claim(id).await;
        assert_eq!(
            (reply.http, reply.code().as_str()),
            (503, "state_unavailable")
        );
        assert!(!reply.json().to_string().contains("candidate"));
        assert_eq!(rig.job_state(id).await, "approved");
    }
    assert_eq!(
        std::fs::read(rig.dir.join("ledger.jsonl")).unwrap(),
        ledger,
        "a claim writes no ledger line"
    );

    std::fs::remove_dir_all(&path).unwrap();
    let reply = rig.claim(id).await;
    assert_eq!(reply.http, 200, "{}", String::from_utf8_lossy(&reply.body));
    assert_eq!(reply.json()["approval"], approval);
    let body = json!({ "id": id, "result": "trusted" });
    let reply = rig.runner("/api/runner/finish", body, Some(id)).await;
    assert_eq!(reply.http, 200, "{}", String::from_utf8_lossy(&reply.body));
}

/// A ledger line that ends a job counts at restore only when it names the
/// job's own project (final security review, F3).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_over_line_naming_another_project_ends_no_saved_job() {
    let mut rig = Rig::new("over-elsewhere").await;
    let id = approved_trust(&rig).await;
    let over = |project: &str| {
        LedgerEntry::from(&JobEvent::OutcomeUnknown {
            id,
            project: project.to_owned(),
            at: SystemTime::UNIX_EPOCH,
        })
    };
    common::store(&rig.dir)
        .append_ledger(&[over("web")])
        .unwrap();
    rig.restart().await;
    assert_eq!(rig.job_state(id).await, "approved");

    common::store(&rig.dir)
        .append_ledger(&[over("net")])
        .unwrap();
    rig.restart().await;
    let reply = rig.claim(id).await;
    assert_eq!(reply.code(), "no_such_request", "{}", reply.http);
}

/// What a runner reports from beyond the id counter ends no job filed later,
/// and leaves the counter where it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_report_from_beyond_the_counter_does_not_touch_the_next_job() {
    let mut rig = Rig::new("beyond-counter").await;
    for id in [1, u64::MAX] {
        let body = json!({ "id": id, "result": "outcome_unknown", "project": "net" });
        let reply = rig.runner("/api/runner/finish", body, Some(id)).await;
        assert_eq!(reply.http, 200, "{id}");
    }
    rig.restart().await;
    let id = approved_trust(&rig).await;
    assert_eq!(id, 1);
    rig.restart().await;
    assert_eq!(rig.job_state(id).await, "approved");
    assert_eq!(rig.claim(id).await.http, 200);
    let body = json!({ "id": id, "result": "trusted" });
    let reply = rig.runner("/api/runner/finish", body, Some(id)).await;
    assert_eq!(reply.http, 200, "{}", String::from_utf8_lossy(&reply.body));
    rig.restart().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_claimed_job_is_never_handed_out_after_a_restart() {
    let mut rig = Rig::new("claim-restart").await;
    let id = approved_trust(&rig).await;
    assert_eq!(rig.claim(id).await.http, 200);
    rig.restart().await;
    let reply = rig.claim(id).await;
    assert_eq!(reply.code(), "already_claimed", "{}", reply.http);
    let body = json!({ "id": id, "result": "trusted" });
    let reply = rig.runner("/api/runner/finish", body, Some(id)).await;
    assert_eq!(reply.http, 200, "{}", String::from_utf8_lossy(&reply.body));
    assert_eq!(rig.job_state(id).await, "done");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approved_job_saved_without_its_device_is_dropped() {
    let mut rig = Rig::new("restart-no-approver").await;
    let id = approved_trust(&rig).await;
    let mut state = rig.state_file();
    state.as_object_mut().unwrap().remove("approvers");
    rig.write_state_file(&state);
    rig.restart().await;
    assert_eq!(rig.job_state(id).await, "gone");
}

// ---------------------------------------------------------------------
// A restart between every two requests.
// ---------------------------------------------------------------------

/// A daemon that is started afresh for every request, with one of each
/// thing it can be asked for configured, and a software security key.
struct Forgetful {
    dir: std::path::PathBuf,
    base: String,
    runner: PrivateKey,
    session: PrivateKey,
    key: SoftKey,
    user: String,
}

/// The configuration of [`Forgetful`].
fn everything(dir: &Path, runner: &PrivateKey) -> Config {
    let mut config = test_config(
        dir,
        &dir.join("user_ca"),
        None,
        &[("net", "r1")],
        &[("r1", runner)],
    );
    config.recipes.insert(
        "sweep".into(),
        RecipeConfig {
            runner: "r1".into(),
            parallel: false,
        },
    );
    config.attest.insert(
        "board".into(),
        AttestServiceConfig {
            description: "Board admin action".into(),
        },
    );
    config
}

const ENROLL_CODE: &str = "ABCDEFGHJKLMNPQR";

fn hex(c: char) -> String {
    c.to_string().repeat(64)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// One request: its status and its JSON body.
async fn http(method: &str, url: String, body: Option<Value>) -> (u16, Value) {
    let method = method.to_owned();
    blocking(move || {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        let mut reply = match (method.as_str(), body) {
            ("GET", _) => agent.get(&url).call().unwrap(),
            (_, body) => agent.post(&url).send_json(body.unwrap()).unwrap(),
        };
        let status = reply.status().as_u16();
        let text = reply.body_mut().read_to_string().unwrap();
        (
            status,
            serde_json::from_str(&text).unwrap_or(Value::String(text)),
        )
    })
    .await
}

fn write_enroll_code(dir: &Path, name: &str) {
    write_code(dir, ENROLL_CODE, name);
}

fn write_code(dir: &Path, code: &str, name: &str) {
    common::store(dir)
        .save_enroll_code(&EnrollCode {
            sha256: sha256_hex(code),
            device_name: name.to_owned(),
            expires_at: unix_now() + 600,
            failures: 0,
        })
        .unwrap();
}

impl Forgetful {
    async fn new(name: &str) -> Forgetful {
        let dir = scratch(name);
        shoephone::ca::UserCa::generate("test CA")
            .unwrap()
            .write_openssh_file(&dir.join("user_ca"))
            .unwrap();
        let runner = runner_key();
        let (client, _d) = start_forgetful(everything(&dir, &runner)).await;
        Forgetful {
            base: client.base().to_owned(),
            dir,
            runner,
            session: runner_key(),
            key: SoftKey::new("localhost", "http://localhost"),
            user: String::new(),
        }
    }

    async fn get(&self, path: &str) -> Value {
        let (status, body) = http("GET", format!("{}{path}", self.base), None).await;
        assert_eq!(status, 200, "{path}: {body}");
        body
    }

    async fn post(&self, path: &str, body: Value) -> Value {
        let (status, reply) = http("POST", format!("{}{path}", self.base), Some(body)).await;
        assert_eq!(status, 200, "{path}: {reply}");
        reply
    }

    async fn runner(&self, path: &str, body: Value, job: Option<u64>) -> Value {
        let (base, key) = (self.base.clone(), self.runner.clone());
        let path = path.to_owned();
        let reply = blocking(move || runner_post(&base, &key, "r1", &path, &body, job)).await;
        assert_eq!(reply.http, 200, "{}", String::from_utf8_lossy(&reply.body));
        reply.json()
    }

    async fn enroll(&mut self) {
        write_enroll_code(&self.dir, "phone");
        let options = self
            .post("/api/enroll/start", json!({ "code": ENROLL_CODE }))
            .await;
        let challenge = options["publicKey"]["challenge"].as_str().unwrap();
        self.user = options["publicKey"]["user"]["id"].as_str().unwrap().into();
        let credential = self.key.register(challenge, 0x45);
        self.post(
            "/api/enroll/finish",
            json!({ "code": ENROLL_CODE, "credential": credential }),
        )
        .await;
    }

    async fn approve(&mut self, id: u64) {
        let options = self.post("/api/approve/start", json!({ "id": id })).await;
        let challenge = options["publicKey"]["challenge"].as_str().unwrap();
        let assertion = self.key.assert(challenge, 0x05, &self.user);
        self.post(
            "/api/approve/finish",
            json!({ "id": id, "credential": assertion }),
        )
        .await;
    }

    async fn ssh_request(&self) -> u64 {
        let public_key = self.session.public_key().to_openssh().unwrap();
        let body = json!({
            "host": "web01", "public_key": public_key,
            "requester": "test", "reason": "restart test: admin",
        });
        self.post("/api/request", body).await["id"]
            .as_u64()
            .unwrap()
    }

    async fn issue(&self) -> String {
        let public_key = self.session.public_key().to_openssh().unwrap();
        let body = json!({ "host": "web01", "public_key": public_key });
        let reply = self.post("/api/issue", body).await;
        reply["certificate"].as_str().unwrap().to_owned()
    }

    /// Plan job `id`, have it approved and claimed, and finish it.
    async fn run_job(&mut self, id: u64, scope: Value, display: Value, result: Value) {
        let polled = self.runner("/api/runner/poll", json!({}), None).await;
        assert_eq!(polled["id"], id);
        let body = json!({ "id": id, "scope": scope, "display": display });
        self.runner("/api/runner/submit", body, Some(id)).await;
        self.approve(id).await;
        self.runner("/api/runner/claim", json!({ "id": id }), Some(id))
            .await;
        self.runner("/api/runner/finish", result, Some(id)).await;
        assert_eq!(self.get(&format!("/api/job/{id}")).await["state"], "done");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_between_every_step() {
    let mut f = Forgetful::new("restart-every-step").await;
    f.enroll().await;

    // SSH: request, approve, issue, renew.
    let id = f.ssh_request().await;
    f.approve(id).await;
    assert_eq!(
        f.get(&format!("/api/request/{id}")).await["state"],
        "approved"
    );
    assert_eq!(f.issue().await, f.issue().await);

    // Terraform trust, with the archive fetched in between.
    let filed = f
        .post(
            "/api/trust",
            json!({ "project": "net", "archive": STANDARD.encode(ARCHIVE),
                    "reason": "restart test: trust" }),
        )
        .await;
    let id = filed["id"].as_u64().unwrap();
    let diff = "+ x\n";
    let scope = json!({
        "kind": "trust", "project": "net", "baseline": null,
        "candidate": hex('c'), "diff": sha256_hex(diff), "schema": hex('5'),
        "policy_version": 1, "files_changed": 1, "lines_added": 1,
        "lines_removed": 0, "schema_changed": false,
    });
    let finish = json!({ "id": id, "result": "trusted" });
    f.run_job(id, scope, json!({ "diff": diff }), finish).await;

    // Apply.
    let manifest = r#"{"size":"small"}"#;
    let filed = f
        .post(
            "/api/apply",
            json!({ "project": "net", "manifest": manifest, "reason": "restart test: apply" }),
        )
        .await;
    let id = filed["id"].as_u64().unwrap();
    let addresses = "create aws_s3_bucket.logs\n";
    let scope = json!({
        "kind": "apply", "project": "net", "revision": hex('c'), "schema": hex('5'),
        "manifest": sha256_hex(manifest), "baseline_manifest": null,
        "baseline_status": "none", "plan": hex('3'), "destructive": false,
        "counts": { "create": 1, "update": 0, "replace": 0, "delete": 0 },
        "addresses": sha256_hex(addresses),
    });
    let display = json!({
        "manifest": manifest, "baseline_manifest": null, "address_text": addresses,
    });
    let finish = json!({ "id": id, "result": "applied" });
    f.run_job(id, scope, display, finish).await;

    // Recipe.
    let entry = json!({
        "name": "sweep", "description": "Sweep the floor",
        "definition": hex('d'), "timeout_minutes": 2, "params": [],
    });
    f.runner("/api/runner/recipes", json!({ "recipes": [entry] }), None)
        .await;
    let filed = f
        .post(
            "/api/run",
            json!({ "recipe": "sweep", "reason": "restart test: run" }),
        )
        .await;
    let id = filed["id"].as_u64().unwrap();
    let args: Vec<String> = Vec::new();
    let scope = json!({
        "kind": "recipe", "recipe": "sweep", "definition": hex('d'),
        "args": args_digest(&args), "tree": null, "runner_nonce": hex('e'),
    });
    let display = json!({
        "recipe": { "description": "Sweep the floor", "args": args, "secrets": [] },
    });
    let finish = json!({
        "id": id, "result": "ran",
        "run": { "exit_status": 0, "duration_ms": 1, "fields": {} },
    });
    f.run_job(id, scope, display, finish).await;

    // Attest.
    let filed = f
        .post(
            "/api/attest",
            json!({ "service": "board", "fields": [{ "key": "action", "value": "delete" }],
                    "service_nonce": "0123456789abcdef", "reason": "restart test: attest" }),
        )
        .await;
    let id = filed["id"].as_u64().unwrap();
    f.approve(id).await;
    assert_eq!(
        f.get(&format!("/api/attest/{id}")).await["state"],
        "approved"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn renew_after_a_restart_returns_the_same_certificate() {
    let mut rig = Forgetful::new("restart-renew").await;
    rig.enroll().await;
    let id = rig.ssh_request().await;
    rig.approve(id).await;
    let first = rig.issue().await;
    assert_eq!(rig.issue().await, first);
    let saved = state_of(&rig.dir);
    assert_eq!(
        saved["certificates"][id.to_string()]["certificate"],
        first.as_str()
    );
}

/// A certificate that does not belong to the window it is saved under is not
/// handed out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_saved_certificate_that_does_not_match_its_window_is_dropped() {
    let mut rig = Forgetful::new("restart-swapped-cert").await;
    rig.enroll().await;
    let id = rig.ssh_request().await;
    rig.approve(id).await;
    let first = rig.issue().await;
    let mut state = state_of(&rig.dir);
    let other = shoephone::ca::UserCa::generate("another CA").unwrap();
    let public_key = rig.session.public_key().to_openssh().unwrap();
    let grant = shoephone::grant::Certificate {
        serial: state["certificates"][id.to_string()]["serial"]
            .as_u64()
            .unwrap(),
        principal: "agent-admin:web01".into(),
        public_key,
        valid_after: std::time::SystemTime::now(),
        valid_before: std::time::SystemTime::now() + std::time::Duration::from_secs(600),
        window_ends_at: std::time::SystemTime::now() + std::time::Duration::from_secs(600),
    };
    let forged = other.sign(&grant, "web01").unwrap().to_openssh().unwrap();
    state["certificates"][id.to_string()]["certificate"] = forged.clone().into();
    put_state(&rig.dir, &state);
    let next = rig.issue().await;
    assert_ne!(next, forged);
    assert_ne!(next, first, "a fresh one is signed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replayed_submit_is_refused_after_a_restart() {
    let mut rig = Rig::new("restart-replay").await;
    let id = rig.file_trust().await;
    rig.runner("/api/runner/poll", json!({}), None).await;
    let diff = "+ x\n";
    let scope = json!({
        "kind": "trust", "project": "net", "baseline": null,
        "candidate": hex('c'), "diff": sha256_hex(diff), "schema": hex('5'),
        "policy_version": 1, "files_changed": 1, "lines_added": 1,
        "lines_removed": 0, "schema_changed": false,
    });
    let body = json!({ "id": id, "scope": scope, "display": { "diff": diff } }).to_string();
    let ts = unix_now();
    let nonce = "replay-me";
    let message = canonical(
        "POST",
        "/api/runner/submit",
        body.as_bytes(),
        Some(id),
        ts,
        nonce,
    );
    let signature = sign(&rig.key, &message).unwrap();
    let send = |base: String| {
        let (body, signature) = (body.clone(), signature.clone());
        blocking(move || {
            let agent: ureq::Agent = ureq::Agent::config_builder()
                .http_status_as_error(false)
                .build()
                .into();
            let mut reply = agent
                .post(format!("{base}/api/runner/submit"))
                .header(RUNNER_HEADER, "r1")
                .header(SIGNATURE_HEADER, signature)
                .header("shoephone-runner-timestamp", ts.to_string())
                .header("shoephone-runner-nonce", nonce)
                .send(body)
                .unwrap();
            let status = reply.status().as_u16();
            let reply: Value = reply.body_mut().read_json().unwrap();
            (
                status,
                reply["code"].as_str().unwrap_or_default().to_owned(),
            )
        })
    };
    assert_eq!(send(rig.client.base().to_owned()).await.0, 200);
    rig.restart().await;
    let (status, code) = send(rig.client.base().to_owned()).await;
    assert_eq!((status, code.as_str()), (401, "stale_signature"));
}

/// A call no runner key signed changes nothing on disk.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unsigned_call_writes_nothing() {
    let rig = Rig::new("restart-unsigned").await;
    rig.runner("/api/runner/refuse", json!({ "id": 999 }), Some(999))
        .await;
    let before = write_mark(&rig.dir);
    let base = rig.client.base().to_owned();
    let stranger = runner_key();
    blocking(move || {
        for path in [
            "/api/runner/submit",
            "/api/runner/claim",
            "/api/runner/finish",
        ] {
            let reply = runner_post(&base, &stranger, "r1", path, &json!({ "id": 1 }), Some(1));
            assert_eq!(reply.http, 401);
        }
    })
    .await;
    assert_eq!(before, write_mark(&rig.dir));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_ceremony_cannot_be_finished_after_a_restart() {
    let mut rig = Forgetful::new("restart-ceremony").await;
    let dir = rig.dir.clone();
    let age = |what: &str| {
        let mut state = state_of(&dir);
        let started = &mut state[what]["started"]["secs_since_epoch"];
        *started = (started.as_u64().unwrap() - 121).into();
        put_state(&dir, &state);
    };

    write_enroll_code(&rig.dir, "phone");
    let options = rig
        .post("/api/enroll/start", json!({ "code": ENROLL_CODE }))
        .await;
    age("enroll");
    let challenge = options["publicKey"]["challenge"].as_str().unwrap();
    let credential = rig.key.register(challenge, 0x45);
    let body = json!({ "code": ENROLL_CODE, "credential": credential });
    let (_, reply) = http(
        "POST",
        format!("{}/api/enroll/finish", rig.base),
        Some(body),
    )
    .await;
    assert_eq!(reply["code"], "no_ceremony", "{reply}");

    rig.enroll().await;
    let id = rig.ssh_request().await;
    let options = rig.post("/api/approve/start", json!({ "id": id })).await;
    age("approve");
    let challenge = options["publicKey"]["challenge"].as_str().unwrap();
    let assertion = rig.key.assert(challenge, 0x05, &rig.user);
    let body = json!({ "id": id, "credential": assertion });
    let (_, reply) = http(
        "POST",
        format!("{}/api/approve/finish", rig.base),
        Some(body),
    )
    .await;
    assert_eq!(reply["code"], "no_ceremony", "{reply}");
}

/// An enrollment comes back only while the console code it began with is
/// still the one that is open.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_enrollment_for_a_replaced_code_is_not_restored() {
    let rig = Forgetful::new("restart-new-code").await;
    write_enroll_code(&rig.dir, "phone");
    let options = rig
        .post("/api/enroll/start", json!({ "code": ENROLL_CODE }))
        .await;
    // The same device, another code.
    let replaced = "RQPNMLKJHGFEDCBA";
    write_code(&rig.dir, replaced, "phone");
    let challenge = options["publicKey"]["challenge"].as_str().unwrap();
    let credential = rig.key.register(challenge, 0x45);
    let body = json!({ "code": replaced, "credential": credential });
    let (_, reply) = http(
        "POST",
        format!("{}/api/enroll/finish", rig.base),
        Some(body),
    )
    .await;
    assert_eq!(reply["code"], "no_ceremony", "{reply}");
}

/// A saved approval ceremony says what it is over, and nothing about which
/// key may answer it: an edited one does not move the challenge off the scope.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_edited_ceremony_cannot_be_answered() {
    let mut rig = Forgetful::new("restart-edited-ceremony").await;
    rig.enroll().await;
    let id = rig.ssh_request().await;
    let options = rig.post("/api/approve/start", json!({ "id": id })).await;
    let mut state = state_of(&rig.dir);
    let saved: Vec<String> = state["approve"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    assert_eq!(saved, ["id", "nonce", "scope", "started"]);
    state["approve"]["nonce"] = hex('0').into();
    put_state(&rig.dir, &state);
    let challenge = options["publicKey"]["challenge"].as_str().unwrap();
    let assertion = rig.key.assert(challenge, 0x05, &rig.user);
    let body = json!({ "id": id, "credential": assertion });
    let (status, _) = http(
        "POST",
        format!("{}/api/approve/finish", rig.base),
        Some(body),
    )
    .await;
    assert_ne!(status, 200);
}

// ---------------------------------------------------------------------
// A daemon whose clock the test sets.
// ---------------------------------------------------------------------

/// A host whose wall clock stands where it is put, and which keeps its log
/// and counts the pushes it is asked to send.
#[derive(Clone)]
struct Clock {
    now: Arc<Mutex<SystemTime>>,
    log: Arc<Mutex<Vec<String>>>,
    pushed: Arc<Mutex<usize>>,
    /// On the Worker the clock, the log and the pushes are the object's.
    object: Arc<Mutex<Option<std::path::PathBuf>>>,
}

/// A daemon that a [`Clock`] started.
enum Timed {
    Here(Arc<Daemon>),
    There(std::path::PathBuf),
}

impl Timed {
    /// Run the daemon's timer now.
    fn reap_expired(&self) {
        match self {
            Timed::Here(daemon) => daemon.reap_expired(),
            Timed::There(dir) => assert_eq!(hook(dir, "POST", "tick", None).0, 200),
        }
    }
}

fn asked<T: serde::de::DeserializeOwned>(dir: &Path, name: &str) -> T {
    let (status, body) = hook(dir, "GET", name, None);
    assert_eq!(status, 200, "{name}");
    serde_json::from_slice(&body).unwrap()
}

impl Clock {
    fn new() -> Clock {
        Clock {
            now: Arc::new(Mutex::new(SystemTime::now())),
            log: Default::default(),
            pushed: Default::default(),
            object: Default::default(),
        }
    }

    fn object(&self) -> Option<std::path::PathBuf> {
        self.object.lock().unwrap().clone()
    }

    fn pass(&self, seconds: u64) {
        if let Some(dir) = self.object() {
            let body = seconds.to_string();
            assert_eq!(hook(&dir, "POST", "advance", Some(body.as_bytes())).0, 200);
        }
        *self.now.lock().unwrap() += Duration::from_secs(seconds);
    }

    fn pushed(&self) -> usize {
        match self.object() {
            Some(dir) => asked(&dir, "pushed"),
            None => *self.pushed.lock().unwrap(),
        }
    }

    fn logged(&self, part: &str) -> bool {
        let lines = match self.object() {
            Some(dir) => asked(&dir, "log"),
            None => self.log.lock().unwrap().clone(),
        };
        lines.iter().any(|l| l.contains(part))
    }

    /// A daemon on `config`, serving on a port of its own.
    async fn start(&self, mut config: Config) -> (String, Timed) {
        // So that there is something for a push to be sent to.
        config.notify = Some(NotifyConfig {
            url: "http://127.0.0.1:1/unused".into(),
            token: None,
            click: None,
        });
        if on_worker() {
            let dir = config.state_dir.clone();
            *self.object.lock().unwrap() = Some(dir.clone());
            let (client, _daemon) = start_remembering(config).await;
            return (client.base().to_owned(), Timed::There(dir));
        }
        let secrets = Secrets {
            ca_key: std::fs::read_to_string(&config.ca_key).unwrap(),
            apns_key: None,
        };
        let storage = Box::new(FileStorage::new(&config.state_dir));
        let host = Arc::new(self.clone());
        let daemon = Arc::new(
            Daemon::new(
                config,
                secrets,
                storage,
                host,
                shoephone::access::Limits::default(),
            )
            .unwrap(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let app = daemon.clone().router();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (base, Timed::Here(daemon))
    }
}

impl Host for Clock {
    fn now(&self) -> SystemTime {
        *self.now.lock().unwrap()
    }
    fn monotonic(&self) -> Instant {
        Instant::now()
    }
    fn log(&self, line: &str) {
        self.log.lock().unwrap().push(line.to_owned());
    }
    fn deliver(&self, batch: Vec<PushRequest>) {
        *self.pushed.lock().unwrap() += batch.len();
    }
}

fn timed_out_lines(dir: &Path) -> usize {
    common::ledger_text(dir)
        .lines()
        .filter(|l| serde_json::from_str::<Value>(l).unwrap()["kind"] == "timed_out")
        .count()
}

/// A request that expires with nothing but the reaper's timer running is
/// ledgered and pushed before it leaves the saved state.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_the_timer_expires_is_ledgered_before_it_is_forgotten() {
    let mut f = Forgetful::new("restart-timer-expiry").await;
    let clock = Clock::new();
    let (base, daemon) = clock.start(everything(&f.dir, &f.runner)).await;
    f.base = base;
    f.ssh_request().await;
    let pushed = clock.pushed();
    clock.pass(6 * 60);
    daemon.reap_expired();
    assert_eq!(timed_out_lines(&f.dir), 1);
    assert_eq!(clock.pushed(), pushed + 1);
    // The process stops here; the next one has nothing more to say.
    let (_, next) = clock.start(everything(&f.dir, &f.runner)).await;
    next.reap_expired();
    assert_eq!(timed_out_lines(&f.dir), 1);
    assert!(state_of(&f.dir)["grants"]["pending"].is_null());
}

/// The same for a request that expires while no daemon runs. Its push waits
/// for the first call, since a daemon is made before anything can be sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_that_expires_while_the_daemon_is_down_is_ledgered_at_start() {
    let mut f = Forgetful::new("restart-down-expiry").await;
    let clock = Clock::new();
    let (base, _daemon) = clock.start(everything(&f.dir, &f.runner)).await;
    f.base = base;
    f.ssh_request().await;
    let pushed = clock.pushed();
    clock.pass(6 * 60);
    let (_, daemon) = clock.start(everything(&f.dir, &f.runner)).await;
    assert_eq!(timed_out_lines(&f.dir), 1);
    assert_eq!(clock.pushed(), pushed, "not sent from the constructor");
    daemon.reap_expired();
    assert_eq!(clock.pushed(), pushed + 1);
    daemon.reap_expired();
    assert_eq!(clock.pushed(), pushed + 1, "sent once");
    let (_, next) = clock.start(everything(&f.dir, &f.runner)).await;
    next.reap_expired();
    assert_eq!(timed_out_lines(&f.dir), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_a_start_drops_of_ceremonies_and_nonces_is_logged() {
    let mut f = Forgetful::new("restart-logged").await;
    let clock = Clock::new();
    let (base, _daemon) = clock.start(everything(&f.dir, &f.runner)).await;
    f.base = base;
    write_enroll_code(&f.dir, "phone");
    f.post("/api/enroll/start", json!({ "code": ENROLL_CODE }))
        .await;
    f.runner("/api/runner/recipes", json!({ "recipes": [] }), None)
        .await;
    clock.pass(3 * 60);
    clock.start(everything(&f.dir, &f.runner)).await;
    assert!(clock.logged("not restoring the enrollment in progress: it has expired"));
    assert!(clock.logged("not restoring 1 saved runner nonce(s)"));
}

/// Calls that take no credential do not make the daemon write: starting an
/// approval again, and finishing one with something that does not verify.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeating_or_failing_an_approval_writes_the_state_once() {
    let mut f = Forgetful::new("restart-ceremony-writes").await;
    f.enroll().await;
    let clock = Clock::new();
    let (base, _daemon) = clock.start(everything(&f.dir, &f.runner)).await;
    f.base = base;
    let id = f.ssh_request().await;
    let dir = f.dir.clone();
    let file = || write_mark(&dir);
    let finish = format!("{}/api/approve/finish", f.base);
    let decline = format!("{}/api/decline", f.base);

    let before = file();
    let options = f.post("/api/approve/start", json!({ "id": id })).await;
    let started = file();
    assert_ne!(before, started, "the first start is saved");
    let challenge = options["publicKey"]["challenge"].as_str().unwrap();

    let bad = f.key.assert(&hex('0'), 0x05, &f.user);
    for wrong in [id, id + 1] {
        clock.pass(1);
        f.post("/api/approve/start", json!({ "id": id })).await;
        assert_eq!(file(), started, "a repeated start");
        let body = json!({ "id": wrong, "credential": bad });
        let (status, _) = http("POST", finish.clone(), Some(body)).await;
        assert_ne!(status, 200);
        assert_eq!(file(), started, "a finish for {wrong} that fails");
        let body = json!({ "id": id + 1 });
        let (status, _) = http("POST", decline.clone(), Some(body)).await;
        assert_ne!(status, 200);
        assert_eq!(file(), started, "a decline of another id");
    }
    // Past half its time, a start begins again, so that there is always time
    // to answer.
    clock.pass(60);
    f.post("/api/approve/start", json!({ "id": id })).await;
    assert_ne!(file(), started);

    // The failures used nothing up: the first challenge is still answered.
    let assertion = f.key.assert(challenge, 0x05, &f.user);
    f.post(
        "/api/approve/finish",
        json!({ "id": id, "credential": assertion }),
    )
    .await;
}

/// A recipe taken out of the configuration and given back is one the runner
/// has not listed since, so it is asked again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recipe_given_back_is_asked_for_again() {
    let dir = scratch("restart-given-back");
    let key = runner_key();
    let ca_key = dir.join("user_ca");
    shoephone::ca::UserCa::generate("test CA")
        .unwrap()
        .write_openssh_file(&ca_key)
        .unwrap();
    let config = |names: &[&str]| {
        let mut config = test_config(&dir, &ca_key, None, &[], &[("r1", &key)]);
        for name in names {
            config.recipes.insert(
                (*name).to_owned(),
                RecipeConfig {
                    runner: "r1".into(),
                    parallel: false,
                },
            );
        }
        config
    };
    let entry = |name: &str| {
        json!({
            "name": name, "description": "Sweep the floor",
            "definition": "d".repeat(64), "timeout_minutes": 2, "params": [],
        })
    };
    let (client, _d) = start_config(config(&["sweep", "mop"])).await;
    let (base, k) = (client.base().to_owned(), key.clone());
    let body = json!({ "recipes": [entry("sweep"), entry("mop")] });
    let reply =
        blocking(move || runner_post(&base, &k, "r1", "/api/runner/recipes", &body, None)).await;
    assert_eq!(reply.http, 200, "{}", String::from_utf8_lossy(&reply.body));
    let (_client, _d) = start_config(config(&["sweep"])).await;
    let (client, _d) = start_config(config(&["sweep", "mop"])).await;
    assert!(wants_catalog(client.base(), &key).await);
}

// ---------------------------------------------------------------------
// One daemon to a state directory.
// ---------------------------------------------------------------------

/// A second daemon on a state directory does not start, and changes nothing:
/// one with other configuration would drop the first one's jobs and remove
/// their blobs.
#[test]
fn a_second_daemon_on_one_state_directory_does_not_start() {
    use std::io::Read as _;
    use std::os::unix::fs::MetadataExt as _;
    let program = Path::new(env!("CARGO_BIN_EXE_shoephoned"));
    let (dir, base) = upgrade_dir("two-daemons");
    let first = Program::start(program, &dir, &base);
    let job = first.file_trust();
    let state = dir.join("state/state.json");
    let blob = dir.join(format!("state/blobs/archive-{job}"));
    let leftover = dir.join("state/state.tmp.999");
    std::fs::write(&leftover, "half written").unwrap();
    let before = std::fs::metadata(&state).unwrap().ino();

    let config = std::fs::read_to_string(dir.join("config.toml")).unwrap();
    let without_projects = config.split("[projects.net]").next().unwrap();
    let other = without_projects.replace(base.trim_start_matches("http://"), "127.0.0.1:0");
    std::fs::write(dir.join("other.toml"), other).unwrap();
    let mut second = Command::new(program)
        .arg("--config")
        .arg(dir.join("other.toml"))
        .arg("serve")
        .env("SHOEPHONED_ALLOW_TEST_HOOKS", "1")
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut status = None;
    for _ in 0..200 {
        status = second.try_wait().unwrap();
        if status.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    if status.is_none() {
        second.kill().unwrap();
        second.wait().unwrap();
    }
    let mut said = String::new();
    second
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut said)
        .unwrap();
    assert_eq!(status.and_then(|s| s.code()), Some(3), "{said}");
    assert!(said.contains("another daemon holds"), "{said}");
    assert_eq!(std::fs::metadata(&state).unwrap().ino(), before);
    assert!(blob.exists());
    assert!(leftover.exists());

    // The lock goes with the process, and the next one clears up.
    drop(first);
    let _next = Program::start(program, &dir, &base);
    assert!(!leftover.exists());
}

// ---------------------------------------------------------------------
// Upgrade and rollback against the last release.
// ---------------------------------------------------------------------

/// The last release before saved work.
const PREVIOUS_RELEASE: &str = "f5b2a08";

/// A checkout of the last release in a git worktree of its own, removed
/// again when the test ends however it ends.
struct OldCheckout {
    path: std::path::PathBuf,
}

impl OldCheckout {
    fn new(path: std::path::PathBuf) -> OldCheckout {
        let added = git(&["worktree", "add", "--detach"])
            .arg(&path)
            .arg(PREVIOUS_RELEASE)
            .status()
            .unwrap();
        assert!(
            added.success(),
            "cannot check out {PREVIOUS_RELEASE}; this needs a clone with its full history"
        );
        OldCheckout { path }
    }

    /// Build its daemon, into a target directory of its own.
    fn build(&self, target: &Path) -> std::path::PathBuf {
        let built = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
            .args(["build", "--features", "test-hooks", "--bin", "shoephoned"])
            .arg("--manifest-path")
            .arg(self.path.join("Cargo.toml"))
            .env("CARGO_TARGET_DIR", target)
            .status()
            .unwrap();
        assert!(built.success(), "{PREVIOUS_RELEASE} does not build");
        target.join("debug/shoephoned")
    }
}

impl Drop for OldCheckout {
    fn drop(&mut self) {
        let _ = git(&["worktree", "remove", "--force"])
            .arg(&self.path)
            .status();
    }
}

fn git(args: &[&str]) -> Command {
    let mut command = Command::new("git");
    command.arg("-C").arg(env!("CARGO_MANIFEST_DIR")).args(args);
    command
}

/// A daemon program running on a state directory, stopped when dropped.
struct Program {
    child: std::process::Child,
    base: String,
}

impl Program {
    fn start(binary: &Path, dir: &Path, base: &str) -> Program {
        let log = std::fs::File::options()
            .create(true)
            .append(true)
            .open(dir.join("daemon.log"))
            .unwrap();
        let child = Command::new(binary)
            .arg("--config")
            .arg(dir.join("config.toml"))
            .arg("serve")
            .env("SHOEPHONED_ALLOW_TEST_HOOKS", "1")
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        let program = Program {
            child,
            base: base.to_owned(),
        };
        for _ in 0..200 {
            if ureq::get(format!("{base}/api/status")).call().is_ok() {
                return program;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let log = std::fs::read_to_string(dir.join("daemon.log")).unwrap_or_default();
        panic!("{} did not start: {log}", binary.display());
    }

    /// The status of one request, and its body as JSON.
    fn call(&self, path: &str, body: Option<Value>) -> (u16, Value) {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        let url = format!("{}{path}", self.base);
        let mut reply = match body {
            None => agent.get(&url).call().unwrap(),
            Some(body) => agent.post(&url).send_json(body).unwrap(),
        };
        let status = reply.status().as_u16();
        (status, reply.body_mut().read_json().unwrap_or(Value::Null))
    }

    /// File and approve an SSH window for `host`.
    fn open_window(&self, host: &str) -> u64 {
        let id = self.request(host).1["id"].as_u64().unwrap();
        let (status, reply) = self.call("/api/test/approve", Some(json!({ "id": id })));
        assert_eq!(status, 200, "{reply}");
        id
    }

    fn request(&self, host: &str) -> (u16, Value) {
        let key = runner_key().public_key().to_openssh().unwrap();
        let body = json!({
            "host": host, "public_key": key, "requester": "test", "reason": "upgrade test",
        });
        self.call("/api/request", Some(body))
    }

    fn file_trust(&self) -> u64 {
        let body = json!({
            "project": "net", "archive": STANDARD.encode(ARCHIVE), "reason": "upgrade test",
        });
        let (status, reply) = self.call("/api/trust", Some(body));
        assert_eq!(status, 200, "{reply}");
        reply["id"].as_u64().unwrap()
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A state directory and config both releases read, and the address they
/// serve on.
fn upgrade_dir(name: &str) -> (std::path::PathBuf, String) {
    let dir = scratch(name);
    shoephone::ca::UserCa::generate("test CA")
        .unwrap()
        .write_openssh_file(&dir.join("user_ca"))
        .unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let runner = runner_key().public_key().to_openssh().unwrap();
    let config = format!(
        "listen = \"127.0.0.1:{port}\"\n\
         state_dir = \"{dir}/state\"\n\
         ca_key = \"{dir}/user_ca\"\n\
         rp_id = \"localhost\"\n\
         rp_origin = \"https://localhost\"\n\
         [principals]\n\
         web01 = \"agent-admin:web01\"\n\
         web02 = \"agent-admin:web02\"\n\
         [runners.r1]\n\
         public_key = \"{runner}\"\n\
         [projects.net]\n\
         runner = \"r1\"\n",
        dir = dir.display(),
    );
    std::fs::write(dir.join("config.toml"), config).unwrap();
    std::fs::create_dir(dir.join("state")).unwrap();
    (dir, format!("http://127.0.0.1:{port}"))
}

fn open_windows(dir: &Path) -> usize {
    let state = read_json(&dir.join("state/state.json"));
    state["grants"]["windows"].as_array().unwrap().len()
}

/// The last release's state loads in this build, and this build's in the last
/// release, so that an upgrade can be taken back. It checks out and builds
/// that release, so it runs only where `SHOEPHONE_UPGRADE_TEST=1` says to:
/// CI's `upgrade` job.
#[test]
fn the_previous_release_starts_on_this_state() {
    if std::env::var_os("SHOEPHONE_UPGRADE_TEST").is_none_or(|v| v != "1") {
        return;
    }
    let work = scratch("upgrade-work");
    let checkout = OldCheckout::new(work.join("previous"));
    let old = checkout.build(&work.join("target"));
    let new = Path::new(env!("CARGO_BIN_EXE_shoephoned"));

    // Upgrade: the window comes through. The old release never saved the
    // job, so the slot it held is free.
    let (dir, base) = upgrade_dir("upgrade-forward");
    let job = {
        let daemon = Program::start(&old, &dir, &base);
        daemon.open_window("web01");
        daemon.file_trust()
    };
    {
        let daemon = Program::start(new, &dir, &base);
        assert_eq!(daemon.call(&format!("/api/job/{job}"), None).0, 404);
        let (status, reply) = daemon.request("web02");
        assert_eq!(status, 200, "{reply}");
        assert_eq!(open_windows(&dir), 1);
    }

    // Rollback: the old release starts, keeps the window, and ignores what
    // it does not know. The blobs stay until a newer daemon removes them.
    let (dir, base) = upgrade_dir("upgrade-back");
    let job = {
        let daemon = Program::start(new, &dir, &base);
        daemon.open_window("web01");
        daemon.file_trust()
    };
    let blob = dir.join(format!("state/blobs/archive-{job}"));
    assert!(blob.exists());
    // A page's session and a used sign-in, which the old release does not
    // know of.
    let state = dir.join("state/state.json");
    let mut saved = read_json(&state);
    saved["sessions"] = serde_json::json!([{
        "cookie_sha256": "0".repeat(64),
        "device": "AAAA",
        "ends": { "secs_since_epoch": 4_000_000_000_u64, "nanos_since_epoch": 0 },
    }]);
    saved["signins"] = serde_json::json!([{ "nonce": "n", "expires": 4_000_000_000_u64 }]);
    std::fs::write(&state, serde_json::to_vec(&saved).unwrap()).unwrap();
    // A line naming the caller that signed, which the old release does not
    // know of either, and a device change.
    let ledger = dir.join("state/ledger.jsonl");
    let mut lines = std::fs::read_to_string(&ledger).unwrap();
    lines.push_str(
        "{\"at\":1,\"kind\":\"killed\",\"host\":\"web09\",\"id\":999,\"caller\":\"agent\"}\n",
    );
    lines.push_str("{\"at\":1,\"kind\":\"device_added\",\"host\":\"phone\"}\n");
    // A result for an id the daemon never handed out: a job's line with no id.
    lines.push_str("{\"at\":1,\"kind\":\"outcome_unknown\",\"host\":\"net\"}\n");
    std::fs::write(&ledger, lines).unwrap();
    {
        let daemon = Program::start(&old, &dir, &base);
        let (status, read) = daemon.call("/api/ledger", None);
        assert_eq!(status, 200, "{read}");
        assert!(read.to_string().contains("web09"), "{read}");
        assert!(read.to_string().contains("outcome_unknown"), "{read}");
        assert_eq!(daemon.call(&format!("/api/job/{job}"), None).0, 404);
        let (status, reply) = daemon.request("web02");
        assert_eq!(status, 200, "{reply}");
        assert_eq!(open_windows(&dir), 1);
        assert!(blob.exists());
    }
    let _daemon = Program::start(new, &dir, &base);
    assert_eq!(open_windows(&dir), 1);
    assert!(!blob.exists());
}
