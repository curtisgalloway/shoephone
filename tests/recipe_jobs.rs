// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! Recipe jobs through the daemon, over real HTTP. No runner can run a
//! recipe yet, so each test plays the runner against the daemon's runner
//! endpoints: it uploads a catalog, polls, submits a scope, claims and
//! finishes, the way `tests/jobs.rs` does for Terraform jobs.

mod common;

use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::Receiver;
use std::time::Duration;

use serde_json::{Value, json};
use shoephone::api::{CATALOG_HEADER, CATALOG_WANTED, MAX_PARAMS_BYTES};
use shoephone::ca::UserCaFiles as _;
use shoephone::client::Client;
use shoephone::config::{Config, RecipeConfig};
use shoephone::runner::recipe::args_digest;
use ssh_key::PrivateKey;

use common::*;

/// What an agent-side call came back with.
struct Answer {
    http: u16,
    text: String,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or_else(|e| panic!("not JSON ({e}): {}", self.text))
    }

    fn code(&self) -> String {
        self.json()["code"].as_str().unwrap_or_default().to_owned()
    }
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into()
}

/// An unauthenticated call, as an agent's machine makes it.
async fn call(base: &str, method: &'static str, path: &str, body: Option<Value>) -> Answer {
    let url = format!("{base}{path}");
    blocking(move || {
        let resp = match (method, body) {
            ("GET", _) => agent().get(&url).call().unwrap(),
            (_, Some(body)) => agent().post(&url).send_json(body).unwrap(),
            (_, None) => agent().post(&url).send_empty().unwrap(),
        };
        Answer {
            http: resp.status().as_u16(),
            text: resp.into_body().read_to_string().unwrap(),
        }
    })
    .await
}

/// A signing runner pointed at a daemon.
#[derive(Clone)]
struct Rig {
    base: String,
    key: PrivateKey,
    name: String,
}

impl Rig {
    fn new(client: &Client, name: &str, key: &PrivateKey) -> Rig {
        Rig {
            base: client.base().to_owned(),
            key: key.clone(),
            name: name.to_owned(),
        }
    }

    async fn post(&self, path: &str, body: Value, job: Option<u64>) -> RunnerReply {
        let r = self.clone();
        let path = path.to_owned();
        blocking(move || runner_post(&r.base, &r.key, &r.name, &path, &body, job)).await
    }

    async fn ok(&self, path: &str, body: Value, job: Option<u64>) -> Value {
        let reply = self.post(path, body, job).await;
        assert_eq!(
            reply.http,
            200,
            "{path}: {}",
            String::from_utf8_lossy(&reply.body)
        );
        reply.json()
    }

    async fn poll(&self) -> Value {
        self.ok("/api/runner/poll", json!({}), None).await
    }

    async fn upload(&self, recipes: Value) -> Value {
        self.ok("/api/runner/recipes", json!({ "recipes": recipes }), None)
            .await
    }

    /// The value of the catalog header on a signed poll, if it is there.
    async fn poll_catalog_header(&self) -> Option<String> {
        let r = self.clone();
        blocking(move || {
            use shoephone::runner_auth;
            let (path, body) = ("/api/runner/poll", b"{}");
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let nonce = format!(
                "header-{ts}-{}",
                ssh_key::rand_core::RngCore::next_u64(&mut ssh_key::rand_core::OsRng)
            );
            let msg = runner_auth::canonical("POST", path, body, None, ts, &nonce);
            let sig = runner_auth::sign(&r.key, &msg).unwrap();
            let resp = agent()
                .post(format!("{}{path}", r.base))
                .header(runner_auth::RUNNER_HEADER, &r.name)
                .header(runner_auth::SIGNATURE_HEADER, sig)
                .header("shoephone-runner-timestamp", ts.to_string())
                .header("shoephone-runner-nonce", nonce)
                .send(&body[..])
                .unwrap();
            assert_eq!(resp.status().as_u16(), 200);
            resp.headers()
                .get(CATALOG_HEADER)
                .map(|v| v.to_str().unwrap().to_owned())
        })
        .await
    }
}

fn hex(c: char) -> String {
    c.to_string().repeat(64)
}

const RECIPE: &str = "dns-record-delete";

/// One catalog entry, as a runner would describe the recipe.
fn entry(name: &str, timeout_minutes: u32) -> Value {
    json!({
        "name": name,
        "description": "Delete one DNS record in the example zone",
        "definition": hex('d'),
        "timeout_minutes": timeout_minutes,
        "params": [
            { "name": "name", "type": "string", "pattern": "^[a-z0-9-]{1,40}$" },
            { "name": "type", "type": "string", "one_of": ["A", "AAAA", "CNAME", "TXT"] },
        ],
    })
}

/// A well-formed recipe scope for `args` and the display that backs it.
fn recipe_pair(recipe: &str, args: &[&str]) -> (Value, Value) {
    let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    let scope = json!({
        "kind": "recipe",
        "recipe": recipe,
        "definition": hex('d'),
        "args": args_digest(&args),
        "tree": null,
        "runner_nonce": hex('e'),
    });
    let display = json!({
        "recipe": {
            "description": "Delete one DNS record in the example zone",
            "args": args,
            "secrets": ["dns-zone-token"],
        },
    });
    (scope, display)
}

struct Setup {
    dir: std::path::PathBuf,
    client: Arc<Client>,
    _daemon: Running,
    base: String,
    pushes: Receiver<String>,
}

/// A daemon with the project `net` and the given recipes, each `(name,
/// runner)`, a fake push topic, and whatever `adjust` changes.
async fn setup(
    name: &str,
    recipes: &[(&str, &str)],
    runners: &[(&str, &PrivateKey)],
    adjust: impl FnOnce(&mut Config),
) -> Setup {
    let dir = scratch(name);
    let ca_key = dir.join("user_ca");
    shoephone::ca::UserCa::generate("test CA")
        .unwrap()
        .write_openssh_file(&ca_key)
        .unwrap();
    let (url, pushes) = fake_topic();
    let notify = shoephone::notify::NotifyConfig {
        url,
        token: None,
        click: None,
    };
    let projects: Vec<(&str, &str)> = runners
        .first()
        .map(|(r, _)| ("net", *r))
        .into_iter()
        .collect();
    let mut config = test_config(&dir, &ca_key, Some(notify), &projects, runners);
    for (recipe, runner) in recipes {
        config.recipes.insert(
            (*recipe).to_owned(),
            RecipeConfig {
                runner: (*runner).to_owned(),
                parallel: false,
            },
        );
    }
    adjust(&mut config);
    let (client, daemon) = start_config(config).await;
    Setup {
        dir,
        base: client.base().to_owned(),
        client: Arc::new(client),
        _daemon: daemon,
        pushes,
    }
}

fn run_body(recipe: &str, params: &str) -> Value {
    json!({
        "recipe": recipe,
        "params": params,
        "reason": "recipe test: remove a stale record",
        "requester": "test",
        "context": "https://example.com/session/1",
    })
}

async fn file_run(base: &str, recipe: &str, params: &str) -> u64 {
    let reply = call(base, "POST", "/api/run", Some(run_body(recipe, params))).await;
    assert_eq!(reply.http, 200, "{}", reply.text);
    let v = reply.json();
    assert_eq!(v["match_code"].as_str().unwrap().split('-').count(), 2);
    v["id"].as_u64().unwrap()
}

async fn status(base: &str, id: u64) -> Value {
    let reply = call(base, "GET", &format!("/api/job/{id}"), None).await;
    assert_eq!(reply.http, 200, "{}", reply.text);
    reply.json()
}

async fn ledger(base: &str) -> Vec<Value> {
    call(base, "GET", "/api/ledger?limit=500", None)
        .await
        .json()
        .as_array()
        .unwrap()
        .clone()
}

/// The ledger kinds recorded for job `id`, oldest first.
async fn ledger_kinds(base: &str, id: u64) -> Vec<String> {
    let mut lines: Vec<(u64, String)> = ledger(base)
        .await
        .iter()
        .filter(|e| e["id"].as_u64() == Some(id))
        .map(|e| {
            (
                e["seq"].as_u64().unwrap(),
                e["kind"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    lines.sort();
    lines.into_iter().map(|(_, kind)| kind).collect()
}

fn push_bodies(rx: &Receiver<String>, want: usize) -> Vec<String> {
    (0..want)
        .map(|_| {
            rx.recv_timeout(Duration::from_secs(5))
                .expect("a push was expected")
        })
        .collect()
}

fn no_more_pushes(rx: &Receiver<String>) {
    let late = rx.recv_timeout(Duration::from_millis(400));
    assert!(late.is_err(), "an unexpected push: {late:?}");
}

async fn approve(base: &str, id: u64) {
    let reply = call(
        base,
        "POST",
        "/api/test/approve_job",
        Some(json!({ "id": id })),
    )
    .await;
    assert_eq!(reply.http, 200, "{}", reply.text);
}

/// Take a filed recipe job through poll, submit, approval and claim, as its
/// runner. Returns the scope the claim handed back.
async fn claim_recipe(rig: &Rig, base: &str, id: u64, args: &[&str]) -> Value {
    let polled = rig.poll().await;
    assert_eq!(polled["id"], id);
    let (scope, display) = recipe_pair(RECIPE, args);
    rig.ok(
        "/api/runner/submit",
        json!({ "id": id, "scope": scope, "display": display }),
        Some(id),
    )
    .await;
    approve(base, id).await;
    rig.ok("/api/runner/claim", json!({ "id": id }), Some(id))
        .await
}

fn trust_pair(project: &str) -> (Value, Value) {
    let diff = "+ resource added\n";
    let scope = json!({
        "kind": "trust",
        "project": project,
        "baseline": null,
        "candidate": hex('c'),
        "diff": shoephone::store::sha256_hex(diff),
        "schema": hex('5'),
        "policy_version": 1,
        "files_changed": 1,
        "lines_added": 1,
        "lines_removed": 0,
        "schema_changed": false,
    });
    (scope, json!({ "diff": diff }))
}

fn apply_pair(project: &str) -> (Value, Value) {
    let address_text = "create a.b\n";
    let manifest = r#"{"region":"us-east-1"}"#;
    let scope = json!({
        "kind": "apply",
        "project": project,
        "revision": hex('c'),
        "schema": hex('5'),
        "manifest": shoephone::store::sha256_hex(manifest),
        "baseline_manifest": null,
        "baseline_status": "none",
        "plan": hex('3'),
        "destructive": false,
        "counts": { "create": 1, "update": 0, "replace": 0, "delete": 0 },
        "addresses": shoephone::store::sha256_hex(address_text),
    });
    let display = json!({
        "manifest": manifest,
        "baseline_manifest": null,
        "address_text": address_text,
    });
    (scope, display)
}

/// A signed runner call that must succeed; its body, exactly as received,
/// is added to `seen`.
async fn seen_post(rig: &Rig, seen: &mut Vec<String>, path: &str, body: Value) -> Value {
    let job = body["id"].as_u64();
    let reply = rig.post(path, body, job).await;
    let text = String::from_utf8(reply.body.clone()).unwrap();
    assert_eq!(reply.http, 200, "{path}: {text}");
    seen.push(text);
    reply.json()
}

/// An agent-side call that must succeed; its body, exactly as received, is
/// added to `seen`.
async fn seen_call(
    s: &Setup,
    seen: &mut Vec<String>,
    method: &'static str,
    path: &str,
    body: Option<Value>,
) -> Value {
    let reply = call(&s.base, method, path, body).await;
    assert_eq!(reply.http, 200, "{path}: {}", reply.text);
    seen.push(reply.text.clone());
    reply.json()
}

/// A trust and then an apply of project `net`, start to finish, through a
/// runner that sends only what a runner from before recipes sends. Returns
/// the body of every reply the daemon gave on the way, each as the bytes
/// received: the filing, each poll, submit, the pending view, the overall
/// status, the test-hook approval, the claim, the finish and the job status,
/// for both jobs (20 bodies).
async fn trust_then_apply(rig: &Rig, s: &Setup) -> Vec<String> {
    use base64::Engine;
    let mut seen = Vec::new();
    let archive = base64::engine::general_purpose::STANDARD.encode(b"tar");
    let jobs = [
        (
            "trust",
            "/api/trust",
            json!({ "project": "net", "archive": archive, "reason": "mix test: trust" }),
            trust_pair("net"),
            "trusted",
        ),
        (
            "apply",
            "/api/apply",
            json!({ "project": "net", "manifest": "{}", "reason": "mix test: apply" }),
            apply_pair("net"),
            "applied",
        ),
    ];
    for (kind, path, body, (scope, display), result) in jobs {
        let filed = seen_call(s, &mut seen, "POST", path, Some(body)).await;
        let id = filed["id"].as_u64().unwrap();
        let polled = seen_post(rig, &mut seen, "/api/runner/poll", json!({})).await;
        assert_eq!((&polled["id"], &polled["kind"]), (&json!(id), &json!(kind)));
        seen_post(
            rig,
            &mut seen,
            "/api/runner/submit",
            json!({ "id": id, "scope": scope, "display": display }),
        )
        .await;
        let pending = seen_call(s, &mut seen, "GET", "/api/pending", None).await;
        assert_eq!(pending["job"]["id"], id);
        let overall = seen_call(s, &mut seen, "GET", "/api/status", None).await;
        assert_eq!(overall["job"]["id"], id);
        seen_call(
            s,
            &mut seen,
            "POST",
            "/api/test/approve_job",
            Some(json!({ "id": id })),
        )
        .await;
        let approved = seen_post(rig, &mut seen, "/api/runner/poll", json!({})).await;
        assert_eq!(approved["state"], "approved");
        let claimed = seen_post(rig, &mut seen, "/api/runner/claim", json!({ "id": id })).await;
        assert_eq!(claimed["kind"], kind);
        seen_post(
            rig,
            &mut seen,
            "/api/runner/finish",
            json!({ "id": id, "result": result }),
        )
        .await;
        let done = seen_call(s, &mut seen, "GET", &format!("/api/job/{id}"), None).await;
        assert_eq!(done["result"], result);
    }
    assert_eq!(seen.len(), 20);
    seen
}

// ---------------------------------------------------------------------
// Acceptance criteria
// ---------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recipe_goes_from_request_to_ran_and_the_declared_field_arrives() {
    let key = runner_key();
    let s = setup("recipe-ran", &[(RECIPE, "r1")], &[("r1", &key)], |_| {}).await;
    let rig = Rig::new(&s.client, "r1", &key);

    let listed = rig.upload(json!([entry(RECIPE, 2)])).await;
    assert_eq!(listed["listed"], json!([RECIPE]));
    assert_eq!(listed["unlisted"], json!([]));
    assert_eq!(listed["missing"], json!([]));

    // The parameter values are the agent's. This one is checked for below:
    // it may reach the runner and the approver, and nowhere else.
    let params = "name=PARAMVALUE123\ntype=A";
    let id = file_run(&s.base, RECIPE, params).await;
    let queued = status(&s.base, id).await;
    assert_eq!(queued["kind"], "recipe");
    assert_eq!(queued["project"], RECIPE);
    assert_eq!(queued["state"], "queued");
    let mut agent_saw = vec![queued.to_string()];
    // The overall status shows the unfinished job; each reading of it is
    // kept, as received, and checked below with the rest.
    let overall = call(&s.base, "GET", "/api/status", None).await;
    assert_eq!(overall.json()["job"]["id"], id, "queued: {}", overall.text);
    agent_saw.push(overall.text);

    // The runner gets the parameters text exactly as the agent sent it.
    let polled = rig.poll().await;
    assert_eq!(polled["id"], id);
    assert_eq!(polled["kind"], "recipe");
    assert_eq!(polled["project"], RECIPE);
    assert_eq!(polled["state"], "working");
    assert_eq!(polled["params"], params);
    assert_eq!(polled["manifest"], Value::Null);
    assert_eq!(polled["trusted"], Value::Null);

    let args = ["--name", "PARAMVALUE123", "--type", "A"];
    let (scope, display) = recipe_pair(RECIPE, &args);
    rig.ok(
        "/api/runner/submit",
        json!({ "id": id, "scope": scope, "display": display }),
        Some(id),
    )
    .await;
    agent_saw.push(status(&s.base, id).await.to_string());
    let overall = call(&s.base, "GET", "/api/status", None).await;
    assert_eq!(
        overall.json()["job"]["state"],
        "waiting",
        "{}",
        overall.text
    );
    agent_saw.push(overall.text);

    // The approver is shown the scope and what backs it.
    let pending = call(&s.base, "GET", "/api/pending", None).await.json();
    let job = &pending["job"];
    assert_eq!(job["id"], id);
    assert_eq!(job["kind"], "recipe");
    assert_eq!(job["project"], RECIPE);
    assert_eq!(job["scope"], scope);
    assert_eq!(job["display"]["recipe"], display["recipe"]);
    assert_eq!(job["reason"], "recipe test: remove a stale record");
    assert_eq!(job["context"], "https://example.com/session/1");
    assert_eq!(job["nonce"].as_str().unwrap().len(), 64);
    assert_eq!(pending["pending"], Value::Null);

    approve(&s.base, id).await;
    let approved = rig.poll().await;
    assert_eq!(
        (&approved["id"], &approved["state"]),
        (&json!(id), &json!("approved"))
    );
    agent_saw.push(status(&s.base, id).await.to_string());

    // The claim hands back exactly the scope that was signed, once.
    let claimed = rig
        .ok("/api/runner/claim", json!({ "id": id }), Some(id))
        .await;
    assert_eq!(claimed, scope);
    let again = rig
        .post("/api/runner/claim", json!({ "id": id }), Some(id))
        .await;
    assert_eq!(
        (again.http, again.code().as_str()),
        (409, "already_claimed")
    );
    assert_eq!(status(&s.base, id).await["state"], "claimed");
    let overall = call(&s.base, "GET", "/api/status", None).await;
    assert_eq!(
        overall.json()["job"]["state"],
        "claimed",
        "{}",
        overall.text
    );
    assert_eq!(overall.json()["job"]["id"], id);
    agent_saw.push(overall.text);

    rig.ok(
        "/api/runner/finish",
        json!({
            "id": id,
            "result": "ran",
            "run": {
                "exit_status": 0,
                "duration_ms": 1250,
                "fields": { "record_id": "0a1b2c3d" },
            },
        }),
        Some(id),
    )
    .await;

    let done = status(&s.base, id).await;
    assert_eq!(done["state"], "done");
    assert_eq!(done["result"], "ran");
    assert_eq!(done["failure"], Value::Null);
    assert_eq!(done["run"]["exit_status"], 0);
    assert_eq!(done["run"]["duration_ms"], 1250);
    assert_eq!(done["run"]["fields"], json!({ "record_id": "0a1b2c3d" }));
    agent_saw.push(done.to_string());

    // A ledger line for each step, under the recipe's name.
    assert_eq!(
        ledger_kinds(&s.base, id).await,
        [
            "recipe_requested",
            "recipe_started",
            "recipe_waiting",
            "job_approved",
            "recipe_ran",
        ]
    );
    let lines = ledger(&s.base).await;
    for line in lines.iter().filter(|e| e["id"].as_u64() == Some(id)) {
        assert_eq!(line["host"], RECIPE, "{line}");
    }
    // And a push for each, with a recipe's own wording.
    assert_eq!(
        push_bodies(&s.pushes, 5),
        [
            "A request was filed.",
            "A command request is being checked.",
            "A command is waiting for your approval.",
            "A request was approved.",
            "A command ran.",
        ]
    );
    no_more_pushes(&s.pushes);

    // Neither a parameter value nor a result field reaches the ledger, and
    // no parameter value reaches the agent's view of the job.
    let ledger_text = serde_json::to_string(&lines).unwrap();
    for private in ["PARAMVALUE123", "0a1b2c3d", "dns-zone-token"] {
        assert!(!ledger_text.contains(private), "{private} in {ledger_text}");
    }
    for body in &agent_saw {
        assert!(!body.contains("PARAMVALUE123"), "{body}");
        assert!(!body.contains("dns-zone-token"), "{body}");
    }
    assert_eq!(
        agent_saw.len(),
        7,
        "four job statuses and three overall ones"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unlisted_recipe_is_refused_before_it_is_queued() {
    let key = runner_key();
    let s = setup(
        "recipe-unlisted",
        &[(RECIPE, "r1"), ("backup-snapshot", "r1")],
        &[("r1", &key)],
        |_| {},
    )
    .await;
    let rig = Rig::new(&s.client, "r1", &key);

    // Not in the daemon's table at all.
    let reply = call(&s.base, "POST", "/api/run", Some(run_body("nope", ""))).await;
    assert_eq!((reply.http, reply.code().as_str()), (400, "unknown_recipe"));
    // In the table, but no runner has listed it.
    let reply = call(&s.base, "POST", "/api/run", Some(run_body(RECIPE, ""))).await;
    assert_eq!(
        (reply.http, reply.code().as_str()),
        (409, "recipe_unavailable")
    );
    // The runner lists one of its two recipes: the other stays refused.
    let listed = rig.upload(json!([entry(RECIPE, 2)])).await;
    assert_eq!(listed["missing"], json!(["backup-snapshot"]));
    let reply = call(
        &s.base,
        "POST",
        "/api/run",
        Some(run_body("backup-snapshot", "")),
    )
    .await;
    assert_eq!(
        (reply.http, reply.code().as_str()),
        (409, "recipe_unavailable")
    );
    // A project's name is not a recipe's.
    let reply = call(&s.base, "POST", "/api/run", Some(run_body("net", ""))).await;
    assert_eq!((reply.http, reply.code().as_str()), (400, "unknown_recipe"));

    // Nothing was queued: no ledger line, no push, no job, nothing for the
    // runner, and the approver's one slot is free.
    assert_eq!(ledger(&s.base).await, Vec::<Value>::new());
    no_more_pushes(&s.pushes);
    let overall = call(&s.base, "GET", "/api/status", None).await.json();
    assert_eq!(overall["job"], Value::Null);
    assert!(rig.poll().await.is_null());
    let id = file_run(&s.base, RECIPE, "").await;
    assert_eq!(status(&s.base, id).await["state"], "queued");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_recipe_list_is_the_uploaded_catalog_and_holds_no_secret() {
    let (k1, k2) = (runner_key(), runner_key());
    let s = setup(
        "recipe-list",
        &[
            (RECIPE, "r1"),
            ("backup-snapshot", "r1"),
            ("site-deploy", "r2"),
        ],
        &[("r1", &k1), ("r2", &k2)],
        |c| c.recipes.get_mut("backup-snapshot").unwrap().parallel = true,
    )
    .await;
    let (r1, r2) = (
        Rig::new(&s.client, "r1", &k1),
        Rig::new(&s.client, "r2", &k2),
    );

    let empty = call(&s.base, "GET", "/api/recipes", None).await;
    assert_eq!(empty.http, 200);
    assert_eq!(empty.json(), json!({ "recipes": [] }));

    // A runner that sent more than the catalog has room for: an `env` table
    // with a secret's name and value. Neither has anywhere to go.
    let mut leaky = entry(RECIPE, 2);
    leaky["env"] = json!({ "DNS_TOKEN": { "secret": "dns-zone-token", "value": "SECRETVALUE9" } });
    leaky["program"] = json!("/usr/local/lib/example/dns-record-delete");
    let mut backup = entry("backup-snapshot", 30);
    backup["params"] = json!([
        { "name": "keep", "type": "number", "min": 1.0, "max": 30.0, "integer": true },
    ]);
    let listed = r1
        .upload(json!([
            leaky,
            backup,
            entry("not-in-the-table", 2),
            entry("site-deploy", 2)
        ]))
        .await;
    assert_eq!(listed["listed"], json!(["backup-snapshot", RECIPE]));
    assert_eq!(
        listed["unlisted"],
        json!([
            { "name": "not-in-the-table", "why": "not_configured" },
            { "name": "site-deploy", "why": "other_runner" },
        ])
    );

    let reply = call(&s.base, "GET", "/api/recipes", None).await;
    let list = reply.json();
    assert_eq!(
        list,
        json!({ "recipes": [
            {
                "name": "backup-snapshot",
                "description": "Delete one DNS record in the example zone",
                "params": [
                    { "name": "keep", "type": "number", "min": 1.0, "max": 30.0,
                      "integer": true, "allow_leading_dash": false },
                ],
                "definition": hex('d'),
                "timeout_minutes": 30,
                "parallel": true,
            },
            {
                "name": RECIPE,
                "description": "Delete one DNS record in the example zone",
                "params": [
                    { "name": "name", "type": "string", "pattern": "^[a-z0-9-]{1,40}$",
                      "integer": false, "allow_leading_dash": false },
                    { "name": "type", "type": "string", "one_of": ["A", "AAAA", "CNAME", "TXT"],
                      "integer": false, "allow_leading_dash": false },
                ],
                "definition": hex('d'),
                "timeout_minutes": 2,
                "parallel": false,
            },
        ] })
    );
    for private in [
        "SECRETVALUE9",
        "dns-zone-token",
        "DNS_TOKEN",
        "/usr/local/lib",
    ] {
        assert!(!reply.text.contains(private), "{private} in {}", reply.text);
    }

    // Another runner cannot list r1's recipe, nor take r1's listing away;
    // it lists its own.
    let other = r2
        .upload(json!([entry(RECIPE, 2), entry("site-deploy", 5)]))
        .await;
    assert_eq!(other["listed"], json!(["site-deploy"]));
    assert_eq!(
        other["unlisted"],
        json!([{ "name": RECIPE, "why": "other_runner" }])
    );
    let names = |v: Value| -> Vec<String> {
        v["recipes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["name"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(
        names(call(&s.base, "GET", "/api/recipes", None).await.json()),
        ["backup-snapshot", RECIPE, "site-deploy"]
    );

    // An upload replaces what that runner sent before.
    let fewer = r1.upload(json!([entry("backup-snapshot", 30)])).await;
    assert_eq!(fewer["missing"], json!([RECIPE]));
    assert_eq!(
        names(call(&s.base, "GET", "/api/recipes", None).await.json()),
        ["backup-snapshot", "site-deploy"]
    );
    let reply = call(&s.base, "POST", "/api/run", Some(run_body(RECIPE, ""))).await;
    assert_eq!(reply.code(), "recipe_unavailable");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_catalog_upload_is_signed_and_checked() {
    let key = runner_key();
    let s = setup("recipe-catalog", &[(RECIPE, "r1")], &[("r1", &key)], |_| {}).await;
    let rig = Rig::new(&s.client, "r1", &key);

    let unsigned = call(
        &s.base,
        "POST",
        "/api/runner/recipes",
        Some(json!({ "recipes": [entry(RECIPE, 2)] })),
    )
    .await;
    assert_eq!((unsigned.http, unsigned.code().as_str()), (401, "unsigned"));
    let stranger = Rig::new(&s.client, "r1", &runner_key());
    let reply = stranger
        .post(
            "/api/runner/recipes",
            json!({ "recipes": [entry(RECIPE, 2)] }),
            None,
        )
        .await;
    assert_eq!((reply.http, reply.code().as_str()), (401, "wrong_runner"));

    let with = |f: &dyn Fn(&mut Value)| {
        let mut e = entry(RECIPE, 2);
        f(&mut e);
        e
    };
    let many: Vec<Value> = (0..257).map(|i| entry(&format!("r{i}"), 2)).collect();
    for (what, recipes) in [
        ("listed twice", json!([entry(RECIPE, 2), entry(RECIPE, 3)])),
        ("a name with a space", json!([entry("a b", 2)])),
        (
            "not a digest",
            json!([with(&|e| e["definition"] = json!("abc"))]),
        ),
        (
            "no timeout",
            json!([with(&|e| e["timeout_minutes"] = json!(0))]),
        ),
        (
            "a description of two lines",
            json!([with(&|e| e["description"] = json!("one\ntwo"))]),
        ),
        (
            "a description that reads backward",
            json!([with(&|e| e["description"] = json!("a\u{202e}b"))]),
        ),
        (
            "an unknown type",
            json!([with(&|e| e["params"][0]["type"] = json!("list"))]),
        ),
        (
            "a bad parameter name",
            json!([with(&|e| e["params"][0]["name"] = json!("Bad-Name"))]),
        ),
        (
            "a parameter twice",
            json!([with(&|e| e["params"][1]["name"] = json!("name"))]),
        ),
        (
            "a pattern with a control character",
            json!([with(&|e| e["params"][0]["pattern"] = json!("a\u{7}b"))]),
        ),
        ("too many recipes", Value::Array(many)),
    ] {
        let reply = rig
            .post("/api/runner/recipes", json!({ "recipes": recipes }), None)
            .await;
        assert_eq!(
            (reply.http, reply.code().as_str()),
            (400, "bad_catalog"),
            "{what}"
        );
    }
    // A refused upload lists nothing.
    assert_eq!(
        call(&s.base, "GET", "/api/recipes", None).await.json(),
        json!({ "recipes": [] })
    );
    rig.upload(json!([entry(RECIPE, 2)])).await;
    // And a later refused one leaves the last good catalog standing.
    let reply = rig
        .post(
            "/api/runner/recipes",
            json!({ "recipes": [entry("a b", 2)] }),
            None,
        )
        .await;
    assert_eq!(reply.http, 400);
    file_run(&s.base, RECIPE, "").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_recipe_reports_its_status_and_no_fields() {
    let key = runner_key();
    let s = setup("recipe-failed", &[(RECIPE, "r1")], &[("r1", &key)], |_| {}).await;
    let rig = Rig::new(&s.client, "r1", &key);
    rig.upload(json!([entry(RECIPE, 2)])).await;
    let id = file_run(&s.base, RECIPE, "name=old-host\ntype=A").await;
    claim_recipe(&rig, &s.base, id, &["--name", "old-host", "--type", "A"]).await;

    let failure = json!({ "category": "exit_status", "addresses": [], "detail": "3" });
    // Each of these is refused and leaves the job claimed.
    for (what, body) in [
        (
            "fields from a failed run",
            json!({ "id": id, "result": "recipe_failed", "failure": failure,
                    "run": { "exit_status": 3, "duration_ms": 9, "fields": { "record_id": "x" } } }),
        ),
        ("ran without a report", json!({ "id": id, "result": "ran" })),
        (
            "ran with a nonzero status",
            json!({ "id": id, "result": "ran",
                    "run": { "exit_status": 3, "duration_ms": 9, "fields": {} } }),
        ),
        (
            "a field value of two lines",
            json!({ "id": id, "result": "ran",
                    "run": { "exit_status": 0, "duration_ms": 9, "fields": { "record_id": "a\nb" } } }),
        ),
        (
            "recipe_failed without a failure",
            json!({ "id": id, "result": "recipe_failed" }),
        ),
        (
            "a failure with what the command printed",
            json!({ "id": id, "result": "recipe_failed",
                    "failure": { "category": "exit_status", "addresses": [],
                                 "detail": "error: token SECRETVALUE9 rejected" } }),
        ),
        (
            "a failure that names addresses",
            json!({ "id": id, "result": "recipe_failed",
                    "failure": { "category": "exit_status", "addresses": ["old-host"], "detail": "3" } }),
        ),
    ] {
        let reply = rig.post("/api/runner/finish", body, Some(id)).await;
        assert_eq!(
            (reply.http, reply.code().as_str()),
            (400, "bad_request"),
            "{what}"
        );
    }
    // A Terraform result does not fit a recipe job, and a `trusted` one
    // never reaches the trust registry: a recipe is no project.
    for (result, refusal) in [
        ("applied", (400, "scope_mismatch")),
        ("trusted", (403, "wrong_runner")),
    ] {
        let reply = rig
            .post(
                "/api/runner/finish",
                json!({ "id": id, "result": result }),
                Some(id),
            )
            .await;
        assert_eq!((reply.http, reply.code().as_str()), refusal, "{result}");
    }
    assert_eq!(common::store(&s.dir).load_trusted().unwrap(), []);
    assert_eq!(status(&s.base, id).await["state"], "claimed");

    rig.ok(
        "/api/runner/finish",
        json!({ "id": id, "result": "recipe_failed", "failure": failure,
                "run": { "exit_status": 3, "duration_ms": 40 } }),
        Some(id),
    )
    .await;
    let done = status(&s.base, id).await;
    assert_eq!(done["result"], "recipe_failed");
    assert_eq!(done["failure"]["category"], "exit_status");
    assert_eq!(done["failure"]["detail"], "3");
    assert_eq!(done["run"]["exit_status"], 3);
    assert_eq!(done["run"]["fields"], json!({}));
    assert_eq!(
        ledger_kinds(&s.base, id).await,
        [
            "recipe_requested",
            "recipe_started",
            "recipe_waiting",
            "job_approved",
            "recipe_failed",
        ]
    );
    assert_eq!(push_bodies(&s.pushes, 5)[4], "A command failed.");

    // A run that was approved and then never started: a failure, no report.
    let id = file_run(&s.base, RECIPE, "name=old-host\ntype=A").await;
    claim_recipe(&rig, &s.base, id, &["--name", "old-host", "--type", "A"]).await;
    rig.ok(
        "/api/runner/finish",
        json!({ "id": id, "result": "recipe_failed",
                "failure": { "category": "recipe_changed", "addresses": [], "detail": null } }),
        Some(id),
    )
    .await;
    let done = status(&s.base, id).await;
    assert_eq!(done["result"], "recipe_failed");
    assert_eq!(done["failure"]["category"], "recipe_changed");
    assert!(done.get("run").is_none(), "{done}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recipe_scope_must_fit_the_job_and_its_display() {
    let key = runner_key();
    let s = setup(
        "recipe-submit",
        &[(RECIPE, "r1"), ("backup-snapshot", "r1")],
        &[("r1", &key)],
        |_| {},
    )
    .await;
    let rig = Rig::new(&s.client, "r1", &key);
    rig.upload(json!([entry(RECIPE, 2), entry("backup-snapshot", 2)]))
        .await;
    let id = file_run(&s.base, RECIPE, "name=old-host\ntype=A").await;
    rig.poll().await;

    let submit = |scope: Value, display: Value| {
        let rig = rig.clone();
        async move {
            rig.post(
                "/api/runner/submit",
                json!({ "id": id, "scope": scope, "display": display }),
                Some(id),
            )
            .await
        }
    };
    let (scope, display) = recipe_pair(RECIPE, &["--name", "old-host"]);

    // The approver would read other arguments than the ones signed for.
    let (_, other) = recipe_pair(RECIPE, &["--name", "new-host"]);
    let reply = submit(scope.clone(), other).await;
    assert_eq!(
        (reply.http, reply.code().as_str()),
        (400, "inconsistent_scope")
    );
    // No display, or a Terraform display.
    let reply = submit(scope.clone(), json!({})).await;
    assert_eq!(
        (reply.http, reply.code().as_str()),
        (400, "inconsistent_scope")
    );
    let reply = submit(scope.clone(), json!({ "diff": "+ x\n" })).await;
    assert_eq!(
        (reply.http, reply.code().as_str()),
        (400, "inconsistent_scope")
    );
    // A scope for another recipe, or of another kind, for this job.
    let (wrong, wrong_display) = recipe_pair("backup-snapshot", &["--name", "old-host"]);
    let reply = submit(wrong, wrong_display).await;
    assert_eq!((reply.http, reply.code().as_str()), (403, "scope_mismatch"));
    let (trust, trust_display) = trust_pair(RECIPE);
    let reply = submit(trust, trust_display).await;
    assert_eq!((reply.http, reply.code().as_str()), (403, "scope_mismatch"));
    // A malformed digest.
    let mut bad = scope.clone();
    bad["definition"] = json!("xyz");
    let reply = submit(bad, display.clone()).await;
    assert_eq!(
        (reply.http, reply.code().as_str()),
        (400, "malformed_scope")
    );

    // None of those moved the job; the right pair does.
    assert_eq!(status(&s.base, id).await["state"], "working");
    assert_eq!(submit(scope, display).await.http, 200);
    assert_eq!(status(&s.base, id).await["state"], "waiting");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recipe_request_shares_the_gate() {
    let key = runner_key();
    let s = setup("recipe-gate", &[(RECIPE, "r1")], &[("r1", &key)], |_| {}).await;
    let rig = Rig::new(&s.client, "r1", &key);
    rig.upload(json!([entry(RECIPE, 2)])).await;

    // An SSH request is waiting: a recipe request is busy, and is not filed.
    let public_key = runner_key().public_key().to_openssh().unwrap();
    let ssh = call(
        &s.base,
        "POST",
        "/api/request",
        Some(json!({ "host": "web01", "public_key": public_key, "reason": "gate test" })),
    )
    .await;
    assert_eq!(ssh.http, 200, "{}", ssh.text);
    let ssh_id = ssh.json()["id"].as_u64().unwrap();
    let reply = call(&s.base, "POST", "/api/run", Some(run_body(RECIPE, ""))).await;
    assert_eq!((reply.http, reply.code().as_str()), (409, "busy"));

    // The SSH request is declined: the cooldown covers a recipe request too.
    let declined = call(
        &s.base,
        "POST",
        "/api/decline",
        Some(json!({ "id": ssh_id })),
    )
    .await;
    assert_eq!(declined.http, 200, "{}", declined.text);
    let reply = call(&s.base, "POST", "/api/run", Some(run_body(RECIPE, ""))).await;
    assert_eq!((reply.http, reply.code().as_str()), (429, "cooldown"));
    assert!(reply.json()["until"].as_u64().is_some());
    assert!(
        !ledger(&s.base)
            .await
            .iter()
            .any(|e| e["kind"] == "recipe_requested"),
        "a refused request was ledgered"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_recipe_blocks_other_requests_and_a_decline_costs_a_cooldown() {
    let key = runner_key();
    let s = setup("recipe-decline", &[(RECIPE, "r1")], &[("r1", &key)], |_| {}).await;
    let rig = Rig::new(&s.client, "r1", &key);
    rig.upload(json!([entry(RECIPE, 2)])).await;

    let id = file_run(&s.base, RECIPE, "name=old-host\ntype=A").await;
    // A second request while the first holds the slot is `busy`, whatever
    // else is wrong with it (here, a blank reason).
    let mut blank_reason = run_body(RECIPE, "");
    blank_reason["reason"] = json!("  ");
    let reply = call(&s.base, "POST", "/api/run", Some(blank_reason)).await;
    assert_eq!(reply.code(), "busy");

    rig.poll().await;
    let (scope, display) = recipe_pair(RECIPE, &["--name", "old-host", "--type", "A"]);
    rig.ok(
        "/api/runner/submit",
        json!({ "id": id, "scope": scope, "display": display }),
        Some(id),
    )
    .await;
    let public_key = runner_key().public_key().to_openssh().unwrap();
    let ssh = call(
        &s.base,
        "POST",
        "/api/request",
        Some(json!({ "host": "web01", "public_key": public_key, "reason": "gate test" })),
    )
    .await;
    assert_eq!((ssh.http, ssh.code().as_str()), (409, "busy"));

    let declined = call(&s.base, "POST", "/api/decline", Some(json!({ "id": id }))).await;
    assert_eq!(declined.http, 200, "{}", declined.text);
    assert_eq!(status(&s.base, id).await["result"], "declined");
    assert_eq!(
        ledger_kinds(&s.base, id).await,
        [
            "recipe_requested",
            "recipe_started",
            "recipe_waiting",
            "job_declined"
        ]
    );
    assert_eq!(push_bodies(&s.pushes, 4)[3], "A request was declined.");
    let reply = call(&s.base, "POST", "/api/run", Some(run_body(RECIPE, ""))).await;
    assert_eq!((reply.http, reply.code().as_str()), (429, "cooldown"));
    // The runner's claim of a declined job is refused.
    let claim = rig
        .post("/api/runner/claim", json!({ "id": id }), Some(id))
        .await;
    assert_eq!(claim.http, 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_body_is_bounded_and_needs_a_reason() {
    let key = runner_key();
    let s = setup("recipe-bounds", &[(RECIPE, "r1")], &[("r1", &key)], |_| {}).await;
    let rig = Rig::new(&s.client, "r1", &key);
    rig.upload(json!([entry(RECIPE, 2)])).await;

    let big = "x".repeat(MAX_PARAMS_BYTES + 1);
    let reply = call(&s.base, "POST", "/api/run", Some(run_body(RECIPE, &big))).await;
    assert_eq!(
        (reply.http, reply.code().as_str()),
        (413, "params_too_large")
    );
    // Far past the limit, the body itself is refused before it is parsed.
    let huge = "x".repeat(MAX_PARAMS_BYTES * 8);
    let reply = call(&s.base, "POST", "/api/run", Some(run_body(RECIPE, &huge))).await;
    assert_eq!(reply.http, 413);
    let mut no_reason = run_body(RECIPE, "");
    no_reason["reason"] = json!("");
    let reply = call(&s.base, "POST", "/api/run", Some(no_reason)).await;
    assert_eq!(
        (reply.http, reply.code().as_str()),
        (400, "reason_required")
    );
    assert_eq!(ledger(&s.base).await, Vec::<Value>::new());

    // Exactly at the limit is accepted, and reaches the runner whole.
    let most = "x".repeat(MAX_PARAMS_BYTES);
    let id = file_run(&s.base, RECIPE, &most).await;
    let polled = rig.poll().await;
    assert_eq!(polled["id"], id);
    assert_eq!(polled["params"].as_str().unwrap().len(), MAX_PARAMS_BYTES);
    rig.ok(
        "/api/runner/refuse",
        json!({ "id": id, "result": "refused",
                "failure": { "category": "params_malformed", "addresses": [], "detail": null } }),
        Some(id),
    )
    .await;

    // A text within the limit is accepted however its sender escaped it:
    // every byte here takes six in the JSON body.
    let escaped = "\u{1}".repeat(MAX_PARAMS_BYTES);
    let body = serde_json::to_string(&run_body(RECIPE, &escaped)).unwrap();
    assert!(body.len() > MAX_PARAMS_BYTES * 6, "{}", body.len());
    let id = file_run(&s.base, RECIPE, &escaped).await;
    let polled = rig.poll().await;
    assert_eq!(polled["id"], id);
    assert_eq!(polled["params"], escaped);
}

// ---------------------------------------------------------------------
// Backlog B14
// ---------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recipe_that_could_outlive_its_claim_is_not_listed_and_is_refused() {
    let key = runner_key();
    let s = setup(
        "recipe-timeout",
        &[(RECIPE, "r1"), ("backup-snapshot", "r1")],
        &[("r1", &key)],
        |c| c.policy.claim_ttl_minutes = Some(30),
    )
    .await;
    let rig = Rig::new(&s.client, "r1", &key);

    // Equal to the claim lifetime is already too long; one minute under is
    // not.
    let listed = rig
        .upload(json!([entry(RECIPE, 30), entry("backup-snapshot", 29)]))
        .await;
    assert_eq!(listed["listed"], json!(["backup-snapshot"]));
    assert_eq!(
        listed["unlisted"],
        json!([{ "name": RECIPE, "why": "timeout_too_long" }])
    );
    assert_eq!(listed["missing"], json!([]));

    let list = call(&s.base, "GET", "/api/recipes", None).await.json();
    let names: Vec<&str> = list["recipes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["backup-snapshot"]);

    let reply = call(&s.base, "POST", "/api/run", Some(run_body(RECIPE, ""))).await;
    assert_eq!(
        (reply.http, reply.code().as_str()),
        (409, "recipe_timeout_too_long")
    );
    assert_eq!(ledger(&s.base).await, Vec::<Value>::new());
    file_run(&s.base, "backup-snapshot", "").await;
}

// ---------------------------------------------------------------------
// Rollout rules
// ---------------------------------------------------------------------

/// Rule 2: recipes are inert until configured.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_recipes_table_the_daemon_behaves_as_before() {
    let key = runner_key();
    let s = setup("recipe-inert", &[], &[("r1", &key)], |_| {}).await;
    let rig = Rig::new(&s.client, "r1", &key);

    let reply = call(
        &s.base,
        "POST",
        "/api/run",
        Some(run_body(RECIPE, "name=a")),
    )
    .await;
    assert_eq!((reply.http, reply.code().as_str()), (400, "unknown_recipe"));
    let list = call(&s.base, "GET", "/api/recipes", None).await;
    assert_eq!((list.http, list.json()), (200, json!({ "recipes": [] })));

    // A runner that knows recipes may still upload; nothing is listed, and
    // nothing is asked of it.
    let listed = rig.upload(json!([entry(RECIPE, 2)])).await;
    assert_eq!(listed["listed"], json!([]));
    assert_eq!(
        listed["unlisted"],
        json!([{ "name": RECIPE, "why": "not_configured" }])
    );
    let reply = call(&s.base, "POST", "/api/run", Some(run_body(RECIPE, ""))).await;
    assert_eq!(reply.code(), "unknown_recipe");
    assert_eq!(
        call(&s.base, "GET", "/api/recipes", None).await.json(),
        json!({ "recipes": [] })
    );
    assert_eq!(rig.poll_catalog_header().await, None);
    assert_eq!(ledger(&s.base).await, Vec::<Value>::new());

    // Trust and apply run as they did, and nothing they send or receive
    // carries a recipe field.
    for body in trust_then_apply(&rig, &s).await {
        for field in ["\"params\"", "\"run\"", "\"recipe\""] {
            assert!(!body.contains(field), "{field} in {body}");
        }
    }
    assert_eq!(
        push_bodies(&s.pushes, 10),
        [
            "A request was filed.",
            "Planning started.",
            "A code change is waiting for your approval.",
            "A request was approved.",
            "A code change was trusted.",
            "A request was filed.",
            "Planning started.",
            "A plan is waiting for your approval.",
            "A request was approved.",
            "A plan was applied.",
        ]
    );
    let kinds: Vec<String> = {
        let mut lines: Vec<(u64, String)> = ledger(&s.base)
            .await
            .iter()
            .map(|e| {
                (
                    e["seq"].as_u64().unwrap(),
                    e["kind"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        lines.sort();
        lines.into_iter().map(|(_, k)| k).collect()
    };
    assert_eq!(
        kinds,
        [
            "trust_requested",
            "review_started",
            "trust_waiting",
            "job_approved",
            "trusted",
            "apply_requested",
            "plan_started",
            "apply_waiting",
            "job_approved",
            "applied",
        ]
    );
}

/// Rule 3, the mix this milestone can test: a daemon that knows recipes
/// with a runner that does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_runner_that_does_not_know_recipes_still_trusts_and_applies() {
    let key = runner_key();
    let s = setup(
        "recipe-old-runner",
        &[(RECIPE, "r1")],
        &[("r1", &key)],
        |_| {},
    )
    .await;
    let rig = Rig::new(&s.client, "r1", &key);

    // The daemon asks for a catalog with a response header such a runner
    // never reads. It sends none, so its recipe stays unlisted and every
    // request for it is refused before it is queued.
    assert_eq!(
        rig.poll_catalog_header().await.as_deref(),
        Some(CATALOG_WANTED)
    );
    assert_eq!(
        call(&s.base, "GET", "/api/recipes", None).await.json(),
        json!({ "recipes": [] })
    );
    let reply = call(&s.base, "POST", "/api/run", Some(run_body(RECIPE, ""))).await;
    assert_eq!(
        (reply.http, reply.code().as_str()),
        (409, "recipe_unavailable")
    );
    assert_eq!(ledger(&s.base).await, Vec::<Value>::new());

    // Its Terraform work is untouched, in the bytes too.
    for body in trust_then_apply(&rig, &s).await {
        for field in ["\"params\"", "\"run\"", "\"recipe\""] {
            assert!(!body.contains(field), "{field} in {body}");
        }
    }
    // Still asking, still unlisted.
    assert_eq!(
        rig.poll_catalog_header().await.as_deref(),
        Some(CATALOG_WANTED)
    );
    let reply = call(&s.base, "POST", "/api/run", Some(run_body(RECIPE, ""))).await;
    assert_eq!(reply.code(), "recipe_unavailable");
}

/// The daemon stops asking for a catalog once it has one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_daemon_asks_for_a_catalog_until_it_has_one() {
    let (k1, k2) = (runner_key(), runner_key());
    let s = setup(
        "recipe-header",
        &[(RECIPE, "r1")],
        &[("r1", &k1), ("r2", &k2)],
        |_| {},
    )
    .await;
    let (r1, r2) = (
        Rig::new(&s.client, "r1", &k1),
        Rig::new(&s.client, "r2", &k2),
    );
    assert_eq!(
        r1.poll_catalog_header().await.as_deref(),
        Some(CATALOG_WANTED)
    );
    // A runner with no recipe in the daemon's table is never asked.
    assert_eq!(r2.poll_catalog_header().await, None);
    r1.upload(json!([])).await;
    assert_eq!(r1.poll_catalog_header().await, None);
}

/// Rule 3: an older runner handed a recipe job (it was downgraded after it
/// listed the recipe) refuses it, as it refuses any kind it does not know.
/// Rule 1: the job ends cleanly and the slot is free at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recipe_job_its_runner_refuses_ends_cleanly_with_no_cooldown() {
    let key = runner_key();
    let s = setup("recipe-refused", &[(RECIPE, "r1")], &[("r1", &key)], |_| {}).await;
    let rig = Rig::new(&s.client, "r1", &key);
    rig.upload(json!([entry(RECIPE, 2)])).await;

    let id = file_run(&s.base, RECIPE, "name=old-host\ntype=A").await;
    let polled = rig.poll().await;
    assert_eq!(polled["kind"], "recipe");
    // What a runner from before recipes sends for a kind it does not know.
    rig.ok(
        "/api/runner/refuse",
        json!({
            "id": id,
            "result": "refused",
            "failure": { "category": "unknown_kind", "addresses": [], "detail": null },
        }),
        Some(id),
    )
    .await;
    let done = status(&s.base, id).await;
    assert_eq!(done["state"], "done");
    assert_eq!(done["result"], "refused");
    assert_eq!(done["failure"]["category"], "unknown_kind");
    assert_eq!(
        ledger_kinds(&s.base, id).await,
        ["recipe_requested", "recipe_started", "plan_refused"]
    );
    assert_eq!(
        push_bodies(&s.pushes, 3),
        [
            "A request was filed.",
            "A command request is being checked.",
            "A request was refused.",
        ]
    );
    // Nobody was asked, so there is no cooldown: the next request is filed.
    let next = file_run(&s.base, RECIPE, "name=old-host\ntype=A").await;
    assert_eq!(status(&s.base, next).await["state"], "queued");

    // The same for a parameter the runner will not accept, in a newer
    // runner's own words. A refusal names the parameter and nothing else:
    // one that carries free text, or a value where a name belongs, is
    // turned away and the job stays where it was.
    rig.poll().await;
    for (what, failure) in [
        (
            "free text",
            json!({ "category": "param_constraint", "addresses": ["name"],
                    "detail": "value PARAMVALUE123 does not match" }),
        ),
        (
            "a value as an address",
            json!({ "category": "param_constraint", "addresses": ["PARAMVALUE123"], "detail": null }),
        ),
        (
            "a resource address",
            json!({ "category": "plan_error", "addresses": ["aws_instance.web"], "detail": null }),
        ),
        (
            "error text",
            json!({ "category": "param_constraint", "addresses": ["name"], "detail": null,
                    "errors": ["PARAMVALUE123 is not allowed"] }),
        ),
    ] {
        for result in ["refused", "plan_failed"] {
            let reply = rig
                .post(
                    "/api/runner/refuse",
                    json!({ "id": next, "result": result, "failure": failure }),
                    Some(next),
                )
                .await;
            assert_eq!(
                (reply.http, reply.code().as_str()),
                (400, "bad_request"),
                "{what}"
            );
        }
    }
    let unmoved = call(&s.base, "GET", &format!("/api/job/{next}"), None).await;
    assert_eq!(unmoved.json()["state"], "working");
    assert!(!unmoved.text.contains("PARAMVALUE123"), "{}", unmoved.text);
    rig.ok(
        "/api/runner/refuse",
        json!({
            "id": next,
            "result": "refused",
            "failure": { "category": "param_constraint", "addresses": ["name"], "detail": null },
        }),
        Some(next),
    )
    .await;
    let done = status(&s.base, next).await;
    assert_eq!(done["failure"]["category"], "param_constraint");
    assert_eq!(done["failure"]["addresses"], json!(["name"]));
    file_run(&s.base, RECIPE, "").await;
}

/// Rule 1: a recipe job nothing picks up (its runner stopped after listing
/// it) ends by itself and gives the slot back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recipe_job_nothing_picks_up_times_out_and_frees_the_slot() {
    let key = runner_key();
    let s = setup(
        "recipe-unclaimed",
        &[(RECIPE, "r1")],
        &[("r1", &key)],
        |c| c.policy.plan_timeout_minutes = Some(0),
    )
    .await;
    let rig = Rig::new(&s.client, "r1", &key);
    rig.upload(json!([entry(RECIPE, 2)])).await;

    let id = file_run(&s.base, RECIPE, "").await;
    let done = status(&s.base, id).await;
    assert_eq!(done["state"], "done");
    assert_eq!(done["result"], "plan_failed");
    assert_eq!(done["failure"]["category"], "plan_timeout");
    assert_eq!(
        ledger_kinds(&s.base, id).await,
        ["recipe_requested", "plan_refused"]
    );
    // No cooldown and no held slot: an SSH request is accepted.
    let public_key = runner_key().public_key().to_openssh().unwrap();
    let ssh = call(
        &s.base,
        "POST",
        "/api/request",
        Some(json!({ "host": "web01", "public_key": public_key, "reason": "after a timeout" })),
    )
    .await;
    assert_eq!(ssh.http, 200, "{}", ssh.text);
    // The runner is handed nothing for the lapsed job.
    assert!(rig.poll().await.is_null());
}

/// Rule 1: a claimed recipe whose runner lost track of it ends
/// `outcome_unknown`, as a claimed apply does. (That a claimed job nobody
/// reports on lapses to the same result is a state-machine test in
/// `crates/approver/src/job.rs`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recipe_whose_outcome_is_lost_ends_outcome_unknown() {
    let key = runner_key();
    let mut kept = None;
    let s = setup("recipe-lapsed", &[(RECIPE, "r1")], &[("r1", &key)], |c| {
        kept = Some(c.clone())
    })
    .await;
    // Ids up to here were handed out, to jobs this daemon no longer holds.
    common::store(&s.dir).save_next_id(10_000).unwrap();
    let (client, _d) = start_config(kept.unwrap()).await;
    let s = Setup {
        base: client.base().to_owned(),
        client: Arc::new(client),
        ..s
    };
    let rig = Rig::new(&s.client, "r1", &key);
    rig.upload(json!([entry(RECIPE, 2)])).await;
    let id = file_run(&s.base, RECIPE, "name=old-host\ntype=A").await;
    claim_recipe(&rig, &s.base, id, &["--name", "old-host", "--type", "A"]).await;

    // The runner lost track and says so; the daemon records it, and a
    // second report for the finished job is refused.
    rig.ok(
        "/api/runner/finish",
        json!({ "id": id, "result": "outcome_unknown" }),
        Some(id),
    )
    .await;
    let done = status(&s.base, id).await;
    assert_eq!(done["result"], "outcome_unknown");
    assert!(done.get("run").is_none(), "{done}");
    assert_eq!(
        ledger_kinds(&s.base, id).await.last().unwrap(),
        "outcome_unknown"
    );
    let late = rig
        .post(
            "/api/runner/finish",
            json!({ "id": id, "result": "ran",
                    "run": { "exit_status": 0, "duration_ms": 1, "fields": { "record_id": "late" } } }),
            Some(id),
        )
        .await;
    assert_eq!(late.http, 404);
    assert!(status(&s.base, id).await.get("run").is_none());

    // A result for a recipe job the daemon has forgotten (it restarted) is
    // taken only as `outcome_unknown`, under the recipe's name.
    let unknown = rig
        .post(
            "/api/runner/finish",
            json!({ "id": 9001, "result": "ran", "project": RECIPE,
                    "run": { "exit_status": 0, "duration_ms": 1, "fields": {} } }),
            Some(9001),
        )
        .await;
    assert_eq!(unknown.http, 404);
    rig.ok(
        "/api/runner/finish",
        json!({ "id": 9001, "result": "outcome_unknown", "project": RECIPE }),
        Some(9001),
    )
    .await;
    assert_eq!(ledger_kinds(&s.base, 9001).await, ["outcome_unknown"]);
}

/// A recipe job is saved, so that a restart keeps it. What it was given
/// stays in `state.json` and, while it waits, in its display blob, both of
/// which only the daemon's user can read. Rule 4: the fields added are ones an older daemon ignores.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recipe_job_is_saved_in_the_private_state_and_nowhere_else() {
    if skips_on_worker("reads the state directory's files and modes") {
        return;
    }
    let key = runner_key();
    let s = setup("recipe-state", &[(RECIPE, "r1")], &[("r1", &key)], |_| {}).await;
    let rig = Rig::new(&s.client, "r1", &key);
    rig.upload(json!([entry(RECIPE, 2)])).await;
    let id = file_run(&s.base, RECIPE, "name=PARAMVALUE123\ntype=A").await;
    let polled = rig.poll().await;
    assert_eq!(polled["id"], id);
    let (scope, display) = recipe_pair(RECIPE, &["--name", "PARAMVALUE123", "--type", "A"]);
    rig.ok(
        "/api/runner/submit",
        json!({ "id": id, "scope": scope, "display": display }),
        Some(id),
    )
    .await;

    // While the job waits, what it is shown with is a blob of its own.
    use std::os::unix::fs::PermissionsExt as _;
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let blobs = s.dir.join("blobs");
    let shown = blobs.join(format!("display-{id}"));
    assert_eq!((mode(&blobs), mode(&shown)), (0o700, 0o600));
    assert!(
        std::fs::read_to_string(&shown)
            .unwrap()
            .contains("PARAMVALUE123")
    );
    approve(&s.base, id).await;
    rig.ok("/api/runner/claim", json!({ "id": id }), Some(id))
        .await;
    let left: Vec<_> = std::fs::read_dir(&blobs).unwrap().collect();
    assert!(left.is_empty(), "{left:?}");

    let saved = read_state(&s.dir);
    let state: Value = serde_json::from_str(&saved).unwrap();
    let mut keys: Vec<&str> = state
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "activities",
            "approvals",
            "approve",
            "approvers",
            "attests",
            "catalogs",
            "certificates",
            "claimed",
            "enroll",
            "grants",
            "jobs",
            "meta",
            "nonces",
            "runs",
            "summaries",
            "version"
        ]
    );
    assert_eq!(state["version"], 1);
    let mode = std::fs::metadata(s.dir.join("state.json")).unwrap();
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&mode.permissions()) & 0o777,
        0o600
    );
    assert!(saved.contains("PARAMVALUE123"), "kept for the job");
    assert!(saved.contains("Delete one DNS record"), "the catalog");
    for file in std::fs::read_dir(&s.dir).unwrap() {
        let path = file.unwrap().path();
        if path.is_file() && path.file_name().unwrap() != "state.json" {
            let text = String::from_utf8_lossy(&std::fs::read(&path).unwrap()).into_owned();
            for private in ["PARAMVALUE123", "Delete one DNS record"] {
                assert!(!text.contains(private), "{private} in {}", path.display());
            }
        }
    }
}

fn read_state(dir: &Path) -> String {
    common::saved_state(dir).unwrap()
}
