// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! What a restarted daemon takes up again, and what it does not. A restart
//! here is a second daemon started on the first one's state directory.

mod common;

use std::path::Path;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use shoephone::api::{ApplyBody, RequestBody, TrustBody};
use shoephone::ca::UserCaFiles as _;
use shoephone::client::{Client, Error};
use shoephone::config::RecipeConfig;
use shoephone::runner_auth::{RUNNER_HEADER, SIGNATURE_HEADER, canonical, sign};
use shoephone::store::sha256_hex;
use ssh_key::PrivateKey;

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
        read_json(&self.dir.join("state.json"))
    }

    fn write_state_file(&self, state: &Value) {
        std::fs::write(self.dir.join("state.json"), state.to_string()).unwrap();
    }

    /// Drop the ledger lines of `kind`.
    fn forget_lines(&self, kind: &str) {
        let path = self.dir.join("ledger.jsonl");
        let kept: String = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .filter(|l| serde_json::from_str::<Value>(l).unwrap()["kind"] != kind)
            .map(|l| format!("{l}\n"))
            .collect();
        std::fs::write(path, kept).unwrap();
    }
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
    std::fs::write(
        rig.dir.join(format!("blobs/display-{id}")),
        json!({ "diff": "+ y\n" }).to_string(),
    )
    .unwrap();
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
    let blobs = dir.join("blobs");
    std::fs::create_dir_all(&blobs).unwrap();
    std::fs::set_permissions(&blobs, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(blobs.join("display-999"), "left behind").unwrap();
    std::fs::write(blobs.join("archive-998.tmp.123"), "half written").unwrap();

    let (_client, _d) = start_reusing(&dir).await;
    let left: Vec<_> = std::fs::read_dir(&blobs).unwrap().collect();
    assert!(left.is_empty(), "{left:?}");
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

    // The listed recipe stays listed. Whether the runner is asked again
    // depends on whether the configuration names more than it sent.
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
