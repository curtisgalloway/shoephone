// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The runner's own check of Terraform approvals, against a daemon that
//! lies: the real daemon and the real ceremony, the runner in-process with
//! the fake terraform, and between them a stand-in that changes what the
//! daemon answers.

mod common;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode};
use axum::response::Response;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use shoephone::api::{ApplyBody, ApprovalWire, ClaimReply, JobScopeWire, JobStatus, TrustBody};
use shoephone::ca::UserCaFiles;
use shoephone::client::Client;
use shoephone::config::Config;
use shoephone::runner::approval::{Approvers, Signed, public_key_text};
use shoephone::runner::config::{
    ApprovalConfig, ApproverConfig, ProjectConfig, RunnerConfig, Source, TerraformCheck,
};
use shoephone::runner::exec;
use shoephone::runner::run::{Runner, TestClocks};
use shoephone::scope::challenge_of;
use ssh_key::{LineEnding, PrivateKey};

use common::*;

const FAKE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/fake-terraform.sh"
);
const CREATE_ONLY: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/plan/create_only.json"
);
const SCHEMA: &str = "[variables.region]\ntype = \"string\"\npattern = \"[a-z]+\"\n";

/// What the stand-in does to the daemon's answers, and what it saw.
#[derive(Default)]
struct Lies {
    /// The next claim's answer carries this as its `approval`; `null` takes
    /// the member away.
    approval: Option<Value>,
    /// The next claim's answer loses `runner_nonce`, as from a daemon that
    /// never heard of it.
    drop_runner_nonce: bool,
    /// The next claim reaches the daemon and its answer is lost.
    drop_claim_reply: bool,
    /// Job `.0` is reported in state `.1`.
    state: Option<(u64, &'static str)>,
    /// Every claim the daemon answered with 200, as it answered.
    claims: Vec<Value>,
    submits: Vec<Value>,
    finishes: Vec<Value>,
}

#[derive(Clone)]
struct Between {
    upstream: Arc<Mutex<String>>,
    lies: Arc<Mutex<Lies>>,
}

async fn pass_on(State(b): State<Between>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let bytes: Bytes = axum::body::to_bytes(body, 64 * 1024 * 1024).await.unwrap();
    let path = parts.uri.path().to_owned();
    let query = parts.uri.path_and_query().unwrap().as_str().to_owned();
    let url = format!("{}{query}", b.upstream.lock().unwrap());
    let get = parts.method == Method::GET;
    let headers: Vec<(String, String)> = parts
        .headers
        .iter()
        .filter(|(k, _)| k.as_str().starts_with("shoephone-") || k.as_str() == "content-type")
        .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap().to_owned()))
        .collect();
    {
        let mut lies = b.lies.lock().unwrap();
        let sent = || serde_json::from_slice::<Value>(&bytes).unwrap();
        match path.as_str() {
            "/api/runner/submit" => lies.submits.push(sent()),
            "/api/runner/finish" => lies.finishes.push(sent()),
            _ => {}
        }
    }
    let (status, mut answer) = blocking(move || {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        let resp = if get {
            let mut r = agent.get(&url);
            for (k, v) in &headers {
                r = r.header(k, v);
            }
            r.call().unwrap()
        } else {
            let mut r = agent.post(&url);
            for (k, v) in &headers {
                r = r.header(k, v);
            }
            r.send(&bytes[..]).unwrap()
        };
        let status = resp.status().as_u16();
        (status, resp.into_body().read_to_vec().unwrap())
    })
    .await;
    let mut status = status;
    {
        let mut lies = b.lies.lock().unwrap();
        if path == "/api/runner/claim" && status == 200 {
            let mut reply: Value = serde_json::from_slice(&answer).unwrap();
            lies.claims.push(reply.clone());
            if std::mem::take(&mut lies.drop_claim_reply) {
                status = 503;
                answer.clear();
            } else {
                match lies.approval.take() {
                    Some(Value::Null) => {
                        reply.as_object_mut().unwrap().remove("approval");
                    }
                    Some(other) => reply["approval"] = other,
                    None => {}
                }
                if std::mem::take(&mut lies.drop_runner_nonce) {
                    reply.as_object_mut().unwrap().remove("runner_nonce");
                }
                answer = serde_json::to_vec(&reply).unwrap();
            }
        }
        if let Some((id, state)) = lies.state
            && path == format!("/api/job/{id}")
            && status == 200
        {
            let mut job: Value = serde_json::from_slice(&answer).unwrap();
            job["state"] = json!(state);
            answer = serde_json::to_vec(&job).unwrap();
        }
    }
    Response::builder()
        .status(StatusCode::from_u16(status).unwrap())
        .body(Body::from(answer))
        .unwrap()
}

struct Fx {
    root: PathBuf,
    /// The daemon itself, which the agent and the approver talk to.
    client: Arc<Client>,
    key: PrivateKey,
    between: Between,
    cfg: RunnerConfig,
    device: Arc<Mutex<softkey::Enrolled>>,
    daemon: Running,
}

fn daemon_config(root: &std::path::Path, key: &PrivateKey) -> Config {
    let dir = root.join("daemon");
    let ca_key = dir.join("user_ca");
    if !ca_key.exists() {
        shoephone::ca::UserCa::generate("test CA")
            .unwrap()
            .write_openssh_file(&ca_key)
            .unwrap();
    }
    let mut config = test_config(
        &dir,
        &ca_key,
        None,
        &[("web", "r1"), ("api", "r1")],
        &[("r1", key)],
    );
    // One test files more requests than a person would in an hour.
    config.policy.max_requests = Some(100);
    config
}

fn listed(key: &softkey::SoftKey) -> ApproverConfig {
    use ring::signature::KeyPair;
    let point = key.key.public_key().as_ref();
    ApproverConfig {
        credential_id: softkey::b64url(&key.cred_id),
        public_key: public_key_text(&point[1..33], &point[33..65]).unwrap(),
    }
}

impl Fx {
    async fn new(name: &str) -> Fx {
        let root = scratch(&format!("hostile-{name}"));
        std::fs::create_dir_all(root.join("daemon")).unwrap();
        let key = runner_key();
        let (client, daemon) = start_remembering(daemon_config(&root, &key)).await;
        let base = client.base().to_owned();
        let dir = root.join("daemon");
        let at = base.clone();
        let device = blocking(move || softkey::enroll(&dir, &at, "phone")).await;

        let between = Between {
            upstream: Arc::new(Mutex::new(base)),
            lies: Arc::default(),
        };
        let app = Router::new().fallback(pass_on).with_state(between.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let key_file = root.join("runner.key");
        key.write_openssh_file(&key_file, LineEnding::LF).unwrap();
        std::fs::create_dir_all(root.join("plugins/registry/p")).unwrap();
        std::fs::write(root.join("plugins/registry/p/provider"), b"provider v1").unwrap();
        let env: BTreeMap<String, Source> = [
            (
                "FAKE_TERRAFORM_RECORD",
                root.join("record").display().to_string(),
            ),
            ("FAKE_TERRAFORM_SHOW", CREATE_ONLY.to_string()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), Source::Value(v)))
        .collect();
        let project = ProjectConfig {
            path: "infra".into(),
            terraform_version: "1.9.8".into(),
            backend_config: BTreeMap::new(),
            env,
            variables: BTreeMap::new(),
            schema_file: "shoephone-schema.toml".into(),
        };
        let approvers = BTreeMap::from([("phone".to_string(), listed(&device.key))]);
        let cfg = RunnerConfig {
            name: "r1".into(),
            daemon: front,
            key: key_file,
            state_dir: root.join("state"),
            log_dir: root.join("logs"),
            log_days: 30,
            terraform: FAKE.into(),
            plugin_dir: root.join("plugins"),
            bwrap: "/usr/bin/bwrap".into(),
            git: "/usr/bin/git".into(),
            review_user: "shoephone-review".into(),
            terraform_user: "shoephone-terraform".into(),
            secret_command: vec!["/bin/echo".into()],
            secret_env: Vec::new(),
            terraform_timeout_minutes: 1,
            max_running_recipes: 4,
            poll_seconds: 2,
            projects: BTreeMap::from([
                ("web".to_string(), project.clone()),
                ("api".to_string(), project),
            ]),
            recipes: BTreeMap::new(),
            approval: Some(ApprovalConfig {
                rp_id: "localhost".into(),
                origins: vec!["http://localhost".into()],
                allow_synced_credentials: false,
                max_age_minutes: 15,
                terraform: TerraformCheck::Required,
            }),
            approvers,
        };
        exec::test_hooks_run_without_sandbox();
        Fx {
            root,
            client: Arc::new(client),
            key,
            between,
            cfg,
            device: Arc::new(Mutex::new(device)),
            daemon,
        }
    }

    fn lies(&self) -> std::sync::MutexGuard<'_, Lies> {
        self.between.lies.lock().unwrap()
    }

    /// A fresh daemon over the same state, keeping what was open.
    async fn restart_daemon(&mut self) {
        let (client, daemon) = start_remembering(daemon_config(&self.root, &self.key)).await;
        *self.between.upstream.lock().unwrap() = client.base().to_owned();
        self.client = Arc::new(client);
        self.daemon = daemon;
    }

    async fn runner(&self) -> Runner {
        let cfg = self.cfg.clone();
        blocking(move || {
            let mut r = Runner::new(cfg).unwrap();
            r.startup().unwrap();
            r
        })
        .await
    }

    async fn trust(&self, project: &str, resource: &str) -> u64 {
        let main =
            format!("variable \"region\" {{}}\nresource \"null_resource\" \"{resource}\" {{}}\n");
        let body = TrustBody {
            project: project.into(),
            archive: STANDARD.encode(archive(&[
                ("infra/main.tf", &main),
                ("infra/shoephone-schema.toml", SCHEMA),
            ])),
            reason: "hostile daemon test".into(),
            requester: "test".into(),
            context: None,
        };
        let c = self.client.clone();
        blocking(move || c.trust(&body)).await.unwrap().id
    }

    async fn apply(&self, region: &str) -> u64 {
        let body = ApplyBody {
            project: "web".into(),
            manifest: format!(r#"{{"region":"{region}"}}"#),
            allow_destroy: false,
            reason: "hostile daemon test".into(),
            requester: "test".into(),
            context: None,
        };
        let c = self.client.clone();
        blocking(move || c.apply(&body)).await.unwrap().id
    }

    async fn approve(&self, id: u64) {
        let base = self.client.base().to_owned();
        let device = self.device.clone();
        blocking(move || device.lock().unwrap().approve(&base, id)).await;
    }

    async fn status(&self, id: u64) -> JobStatus {
        let c = self.client.clone();
        blocking(move || c.job(id)).await.unwrap()
    }

    /// The runner takes job `id` as far as waiting for approval.
    async fn submitted(&self, runner: Runner, id: u64) -> Runner {
        let runner = step(runner).await;
        let st = self.status(id).await;
        assert_eq!(st.state, "waiting", "{st:?}");
        runner
    }

    /// Submits, approves and lets the runner act. A lost claim reply takes a
    /// second pass, and a third where the first only reports the failure.
    async fn finish(&self, runner: Runner, id: u64) -> (Runner, JobStatus) {
        let mut runner = self.submitted(runner, id).await;
        self.approve(id).await;
        for _ in 0..3 {
            runner = step(runner).await;
            let st = self.status(id).await;
            if st.state == "done" {
                return (runner, st);
            }
        }
        panic!("job {id} did not end: {:?}", self.status(id).await);
    }

    /// A trust of `web` that goes through, so that applies can be planned.
    async fn trusted(&self, runner: Runner) -> Runner {
        let id = self.trust("web", "c").await;
        let (runner, st) = self.finish(runner, id).await;
        assert_eq!(st.result.as_deref(), Some("trusted"), "{st:?}");
        runner
    }

    fn trusted_json(&self, project: &str) -> Option<String> {
        std::fs::read_to_string(
            self.cfg
                .state_dir
                .join(format!("projects/{project}/trusted.json")),
        )
        .ok()
    }

    /// How many times terraform was run with `apply`.
    fn applies(&self) -> usize {
        std::fs::read_to_string(self.root.join("record"))
            .unwrap_or_default()
            .matches("planfile:")
            .count()
    }

    /// The claim answers the daemon gave, latest last.
    fn last_claim(&self) -> ClaimReply {
        serde_json::from_value(self.lies().claims.last().unwrap().clone()).unwrap()
    }

    /// An approval by the listed device over `bytes`.
    fn sign(&self, bytes: &[u8], nonce: &str) -> Value {
        let mut device = self.device.lock().unwrap();
        let challenge = softkey::b64url(&challenge_of(bytes));
        let handle = device.user_handle.clone();
        wire(nonce, &device.key.assert(&challenge, 0x05, &handle))
    }

    /// Lets job `id` run to its end and requires that it ended
    /// `approval_unverified` with no apply and no change to what is trusted.
    async fn refused(&self, runner: Runner, id: u64) -> Runner {
        let before = (self.trusted_json("web"), self.trusted_json("api"));
        let applies = self.applies();
        let (runner, st) = self.finish(runner, id).await;
        assert_eq!(st.result.as_deref(), Some("apply_failed"), "{st:?}");
        assert_eq!(st.failure.unwrap().category, "approval_unverified");
        assert_eq!(self.applies(), applies, "terraform apply ran");
        assert_eq!(
            (self.trusted_json("web"), self.trusted_json("api")),
            before,
            "what is trusted changed"
        );
        runner
    }
}

fn wire(nonce: &str, assertion: &Value) -> Value {
    json!({
        "nonce": nonce,
        "credential_id": assertion["rawId"],
        "authenticator_data": assertion["response"]["authenticatorData"],
        "client_data_json": assertion["response"]["clientDataJSON"],
        "signature": assertion["response"]["signature"],
    })
}

fn archive(files: &[(&str, &str)]) -> Vec<u8> {
    let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut tar = tar::Builder::new(gz);
    for (path, content) in files {
        let mut h = tar::Header::new_gnu();
        h.set_size(content.len() as u64);
        h.set_mode(0o644);
        h.set_entry_type(tar::EntryType::Regular);
        h.set_cksum();
        tar.append_data(&mut h, path, content.as_bytes()).unwrap();
    }
    tar.into_inner().unwrap().finish().unwrap()
}

async fn step(mut runner: Runner) -> Runner {
    blocking(move || {
        // A lost reply is an error of the pass; the next one finds out.
        if let Err(e) = runner.step() {
            eprintln!("step: {e}");
        }
        runner
    })
    .await
}

/// The signed bytes of the trust or apply scope in `claim`, after `change`
/// altered its JSON form.
fn bytes_of(claim: &ClaimReply, change: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut scope = serde_json::to_value(&claim.scope).unwrap();
    change(&mut scope);
    let nonce = &claim.approval.as_ref().unwrap().nonce;
    match serde_json::from_value(scope).unwrap() {
        JobScopeWire::Trust(t) => t.to_scope().bytes_to_sign(nonce),
        JobScopeWire::Apply(a) => a.to_scope().unwrap().bytes_to_sign(nonce),
        JobScopeWire::Recipe(_) => None,
    }
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approved_trust_and_apply_go_through() {
    let fx = Fx::new("good").await;
    let runner = fx.runner().await;
    let runner = fx.trusted(runner).await;
    assert!(fx.trusted_json("web").is_some());
    let scope = fx.lies().submits[0]["scope"].clone();
    assert_eq!(scope["runner_nonce"].as_str().unwrap().len(), 64);
    let id = fx.apply("west").await;
    let (_, st) = fx.finish(runner, id).await;
    assert_eq!(st.result.as_deref(), Some("applied"), "{st:?}");
    assert_eq!(fx.applies(), 1);
    assert_eq!(fx.lies().submits[1]["checks_approval"], json!(true));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_signature_runs_nothing() {
    let fx = Fx::new("nosig").await;
    let runner = fx.runner().await;
    let id = fx.trust("web", "c").await;
    fx.lies().approval = Some(Value::Null);
    let runner = fx.refused(runner, id).await;
    assert_eq!(fx.trusted_json("web"), None);

    let runner = fx.trusted(runner).await;
    let id = fx.apply("west").await;
    fx.lies().approval = Some(Value::Null);
    fx.refused(runner, id).await;
}

/// A daemon from before this change drops the runner's nonce and keeps no
/// approval: the claim has neither.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_older_daemon_ends_as_unverified_not_as_something_else() {
    let fx = Fx::new("older").await;
    let runner = fx.runner().await;
    let id = fx.trust("web", "c").await;
    {
        let mut lies = fx.lies();
        lies.approval = Some(Value::Null);
        lies.drop_runner_nonce = true;
    }
    fx.refused(runner, id).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn yesterdays_trust_approval_is_refused() {
    let fx = Fx::new("yesterday").await;
    let runner = fx.runner().await;
    // The approval of this trust is made and seen, and never used.
    let id = fx.trust("web", "c").await;
    fx.lies().drop_claim_reply = true;
    let runner = fx.refused(runner, id).await;
    let old = fx.last_claim();
    drop(runner);

    // The runner restarts; the same project, baseline and diff again.
    let runner = fx.runner().await;
    let id = fx.trust("web", "c").await;
    fx.lies().approval = Some(serde_json::to_value(old.approval.as_ref().unwrap()).unwrap());
    fx.refused(runner, id).await;
    let new = fx.last_claim();
    let (JobScopeWire::Trust(a), JobScopeWire::Trust(b)) = (old.scope, new.scope) else {
        panic!("not trusts");
    };
    assert_eq!((a.baseline, a.diff), (b.baseline, b.diff));
    assert_ne!(a.runner_nonce, b.runner_nonce);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_jobs_apply_approval_is_refused() {
    let fx = Fx::new("otherapply").await;
    let runner = fx.runner().await;
    let runner = fx.trusted(runner).await;
    let id = fx.apply("west").await;
    let (runner, st) = fx.finish(runner, id).await;
    assert_eq!(st.result.as_deref(), Some("applied"), "{st:?}");
    let first = fx.last_claim().approval.unwrap();
    let id = fx.apply("east").await;
    fx.lies().approval = Some(serde_json::to_value(first).unwrap());
    fx.refused(runner, id).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_projects_approvals_swapped_are_refused() {
    let fx = Fx::new("swap").await;
    let mut runner = fx.runner().await;
    let mut seen = Vec::new();
    for project in ["web", "api"] {
        let id = fx.trust(project, "c").await;
        fx.lies().drop_claim_reply = true;
        runner = fx.refused(runner, id).await;
        seen.push(fx.last_claim().approval.unwrap());
    }
    for (project, other) in ["web", "api"].into_iter().zip([1, 0]) {
        let id = fx.trust(project, "c").await;
        fx.lies().approval = Some(serde_json::to_value(&seen[other]).unwrap());
        runner = fx.refused(runner, id).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signature_over_anything_but_the_submitted_scope_is_refused() {
    let fx = Fx::new("changed").await;
    let runner = fx.runner().await;
    let runner = fx.trusted(runner).await;
    // What a changed trust is signed against: a real claim of one.
    let trust = fx.last_claim();
    let id = fx.apply("west").await;
    let (mut runner, st) = fx.finish(runner, id).await;
    assert_eq!(st.result.as_deref(), Some("applied"), "{st:?}");
    let apply = fx.last_claim();

    let other = json!("f".repeat(64));
    for (member, is_trust) in [
        ("baseline", true),
        ("candidate", true),
        ("diff", true),
        ("baseline_manifest", false),
        ("plan", false),
        ("addresses", false),
    ] {
        let id = if is_trust {
            fx.trust("web", "d").await
        } else {
            fx.apply("east").await
        };
        runner = fx.submitted(runner, id).await;
        let submitted = fx.lies().submits.last().unwrap()["scope"].clone();
        let like = if is_trust { &trust } else { &apply };
        let like = ClaimReply {
            scope: serde_json::from_value(submitted).unwrap(),
            approval: like.approval.clone(),
        };
        let nonce = "a".repeat(64);
        let mut like = like;
        like.approval.as_mut().unwrap().nonce = nonce.clone();
        let bytes = bytes_of(&like, |s| s[member] = other.clone());
        fx.lies().approval = Some(fx.sign(&bytes, &nonce));
        fx.approve(id).await;
        runner = step(runner).await;
        let st = fx.status(id).await;
        assert_eq!(
            st.failure.map(|f| f.category).as_deref(),
            Some("approval_unverified"),
            "{member}"
        );
    }
    assert_eq!(fx.applies(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_v1_approval_for_a_v2_request_is_refused() {
    let fx = Fx::new("v1").await;
    let runner = fx.runner().await;
    let id = fx.trust("web", "c").await;
    let runner = fx.submitted(runner, id).await;
    let mut scope = fx.lies().submits[0]["scope"].clone();
    scope.as_object_mut().unwrap().remove("runner_nonce");
    let JobScopeWire::Trust(v1) = serde_json::from_value(scope).unwrap() else {
        panic!("not a trust");
    };
    let nonce = "a".repeat(64);
    let bytes = v1.to_scope().bytes_to_sign(&nonce).unwrap();
    assert!(bytes.starts_with(b"shoephone-trust-v1\n"));
    fx.lies().approval = Some(fx.sign(&bytes, &nonce));
    fx.approve(id).await;
    let _runner = step(runner).await;
    let st = fx.status(id).await;
    assert_eq!(st.failure.unwrap().category, "approval_unverified");
    assert_eq!(fx.trusted_json("web"), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_the_runner_does_not_list_is_refused() {
    let mut fx = Fx::new("unlisted").await;
    let stranger = softkey::SoftKey::new("localhost", "http://localhost");
    fx.cfg.approvers = BTreeMap::from([("spare".to_string(), listed(&stranger))]);
    let runner = fx.runner().await;
    let id = fx.trust("web", "c").await;
    fx.refused(runner, id).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_claim_reply_runs_nothing() {
    let fx = Fx::new("lost").await;
    let runner = fx.runner().await;
    let id = fx.trust("web", "c").await;
    fx.lies().drop_claim_reply = true;
    let runner = fx.refused(runner, id).await;

    let runner = fx.trusted(runner).await;
    let id = fx.apply("west").await;
    fx.lies().drop_claim_reply = true;
    fx.refused(runner, id).await;
}

/// The daemon says a job is claimed while it still waits, so there was no
/// claim and there is nothing to check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claimed_with_nothing_to_show_runs_nothing() {
    let fx = Fx::new("claimed").await;
    let runner = fx.runner().await;
    let id = fx.trust("web", "c").await;
    let runner = fx.submitted(runner, id).await;
    fx.lies().state = Some((id, "claimed"));
    let _runner = step(runner).await;
    assert_eq!(fx.trusted_json("web"), None);
    let sent = fx.lies().finishes.last().unwrap().clone();
    assert_eq!(sent["failure"]["category"], "approval_unverified", "{sent}");
}

/// The first claim's answer, approval and all, given again as the answer to
/// a second claim.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approval_answered_twice_runs_once() {
    let fx = Fx::new("twice").await;
    let runner = fx.runner().await;
    let id = fx.trust("web", "c").await;
    let (runner, st) = fx.finish(runner, id).await;
    assert_eq!(st.result.as_deref(), Some("trusted"), "{st:?}");
    let first = fx.last_claim().approval.unwrap();
    let id = fx.trust("web", "d").await;
    fx.lies().approval = Some(serde_json::to_value(first).unwrap());
    fx.refused(runner, id).await;
}

/// The order of the P-256 group.
const ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// The other valid signature for the same message and key: `(r, n - s)`.
fn mirrored(signature: &str) -> String {
    let der = URL_SAFE_NO_PAD.decode(signature).unwrap();
    let r_len = usize::from(der[3]);
    let r = &der[2..4 + r_len];
    let s = &der[6 + r_len..];
    let mut wide = [0u8; 32];
    let digits = &s[s.len().saturating_sub(32)..];
    wide[32 - digits.len()..].copy_from_slice(digits);
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = i16::from(ORDER[i]) - i16::from(wide[i]) - borrow;
        borrow = i16::from(d < 0);
        out[i] = d.rem_euclid(256) as u8;
    }
    let mut s: Vec<u8> = out.iter().copied().skip_while(|&b| b == 0).collect();
    if s[0] >= 0x80 {
        s.insert(0, 0);
    }
    let mut body = r.to_vec();
    body.extend([0x02, s.len() as u8]);
    body.extend(s);
    let mut der = vec![0x30, body.len() as u8];
    der.extend(body);
    URL_SAFE_NO_PAD.encode(der)
}

/// Two applies with the same manifest, baseline and plan have the same
/// signed scope. The one approval, in either of its two signature forms,
/// applies it once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_altered_but_valid_signature_cannot_be_spent_twice() {
    let fx = Fx::new("mirror").await;
    let runner = fx.runner().await;
    let runner = fx.trusted(runner).await;
    let id = fx.apply("west").await;
    let (runner, st) = fx.finish(runner, id).await;
    assert_eq!(st.result.as_deref(), Some("applied"), "{st:?}");

    let mut fx = fx;
    fx.cfg.projects.get_mut("web").unwrap().env.insert(
        "FAKE_TERRAFORM_PLAN_TAG".into(),
        Source::Value("second".into()),
    );
    drop(runner);
    let runner = fx.runner().await;
    let id = fx.apply("west").await;
    let (runner, st) = fx.finish(runner, id).await;
    assert_eq!(st.result.as_deref(), Some("applied"), "{st:?}");
    let used = fx.last_claim();
    let approval = used.approval.clone().unwrap();

    let again = ApprovalWire {
        signature: mirrored(&approval.signature),
        ..approval.clone()
    };
    assert_ne!(again.signature, approval.signature);
    let JobScopeWire::Apply(scope) = &used.scope else {
        panic!("not an apply");
    };
    let approvers = Approvers::from_config(fx.cfg.approval.as_ref(), &fx.cfg.approvers).unwrap();
    let scope = scope.to_scope().unwrap();
    assert_eq!(
        approvers.verify(Signed::Apply(&scope), Some(&again)),
        Ok("phone"),
        "the altered signature is itself valid"
    );

    let mut runner = runner;
    for replayed in [approval, again] {
        let id = fx.apply("west").await;
        fx.lies().approval = Some(serde_json::to_value(replayed).unwrap());
        runner = fx.refused(runner, id).await;
        let JobScopeWire::Apply(now) = fx.last_claim().scope else {
            panic!("not an apply");
        };
        assert_eq!(now.to_scope().unwrap(), scope, "the same scope");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approval_that_comes_too_late_is_refused() {
    let fx = Fx::new("late").await;
    let mut runner = fx.runner().await;
    runner = fx.trusted(runner).await;
    let late = TestClocks {
        monotonic: std::time::Duration::from_secs(16 * 60),
        ..TestClocks::default()
    };
    runner.test_hooks_clocks(late);
    let id = fx.trust("web", "d").await;
    let runner = fx.refused(runner, id).await;
    let id = fx.apply("west").await;
    fx.refused(runner, id).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_that_cannot_be_written_or_read_refuses_the_job() {
    let fx = Fx::new("records").await;
    let runner = fx.runner().await;
    let project = fx.cfg.state_dir.join("projects/web");

    // The nonce cannot be written: nobody is asked.
    std::fs::create_dir_all(project.join("nonce.json/x")).unwrap();
    let id = fx.trust("web", "c").await;
    let runner = step(runner).await;
    let st = fx.status(id).await;
    assert_eq!(st.result.as_deref(), Some("plan_failed"), "{st:?}");
    assert_eq!(st.failure.unwrap().category, "journal_unavailable");
    std::fs::remove_dir_all(project.join("nonce.json")).unwrap();

    let runner = fx.trusted(runner).await;
    std::fs::write(project.join("used-plans.json"), b"{").unwrap();
    let id = fx.apply("west").await;
    let (_, st) = fx.finish(runner, id).await;
    assert_eq!(st.result.as_deref(), Some("apply_failed"), "{st:?}");
    assert_eq!(st.failure.unwrap().category, "journal_unavailable");
    assert_eq!(fx.applies(), 0);
}

/// A good approval is not enough: the nonce must still be on record, unused,
/// when it is spent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trust_whose_nonce_record_is_gone_or_damaged_installs_nothing() {
    let fx = Fx::new("gone").await;
    let mut runner = fx.runner().await;
    let record = fx.cfg.state_dir.join("projects/web/nonce.json");
    for (damage, category) in [
        (None, "approval_unverified"),
        (Some("{"), "journal_unavailable"),
    ] {
        let id = fx.trust("web", "c").await;
        runner = fx.submitted(runner, id).await;
        match damage {
            None => std::fs::remove_file(&record).unwrap(),
            Some(text) => std::fs::write(&record, text).unwrap(),
        }
        fx.approve(id).await;
        runner = step(runner).await;
        let st = fx.status(id).await;
        assert_eq!(st.failure.unwrap().category, category);
        assert_eq!(fx.trusted_json("web"), None);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_runner_restart_between_approval_and_claim_runs_nothing() {
    let fx = Fx::new("restart").await;
    let runner = fx.runner().await;
    let id = fx.trust("web", "c").await;
    let runner = fx.submitted(runner, id).await;
    fx.approve(id).await;
    drop(runner);
    let runner = fx.runner().await;
    let _runner = step(runner).await;
    assert_eq!(fx.status(id).await.state, "done");
    assert_eq!(fx.trusted_json("web"), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_daemon_restart_keeps_the_approval() {
    let mut fx = Fx::new("daemonrestart").await;
    let runner = fx.runner().await;
    let runner = fx.trusted(runner).await;
    let id = fx.apply("west").await;
    let runner = fx.submitted(runner, id).await;
    // Once with the job waiting, and once approved.
    fx.restart_daemon().await;
    fx.approve(id).await;
    fx.restart_daemon().await;
    let _runner = step(runner).await;
    let st = fx.status(id).await;
    assert_eq!(st.result.as_deref(), Some("applied"), "{st:?}");
}

fn switch(fx: &mut Fx, to: TerraformCheck) {
    fx.cfg.approval.as_mut().unwrap().terraform = to;
}

/// Each apply's saved plan differs, as a real one does.
fn next_plan(fx: &mut Fx, tag: &str) {
    for project in fx.cfg.projects.values_mut() {
        project.env.insert(
            "FAKE_TERRAFORM_PLAN_TAG".into(),
            Source::Value(tag.to_string()),
        );
    }
}

async fn applied(fx: &mut Fx, runner: Runner, tag: &str) -> Runner {
    drop(runner);
    next_plan(fx, tag);
    let runner = fx.runner().await;
    let id = fx.apply("west").await;
    let (runner, st) = fx.finish(runner, id).await;
    assert_eq!(st.result.as_deref(), Some("applied"), "{st:?}");
    runner
}

/// What was trusted while the check was off was trusted on the daemon's
/// word. With the check on it is no trust at all until it is trusted again,
/// whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trust_from_before_the_check_must_be_made_again() {
    let mut fx = Fx::new("turnon").await;
    switch(&mut fx, TerraformCheck::Off);
    let runner = fx.runner().await;
    let runner = fx.trusted(runner).await;
    let runner = applied(&mut fx, runner, "off").await;
    let old = fx.trusted_json("web").unwrap();
    assert!(!old.contains("verified"), "{old}");
    let applies = fx.applies();

    switch(&mut fx, TerraformCheck::Required);
    drop(runner);
    let runner = fx.runner().await;
    let id = fx.apply("west").await;
    let runner = step(runner).await;
    let st = fx.status(id).await;
    assert_eq!(st.result.as_deref(), Some("refused"), "{st:?}");
    assert_eq!(st.failure.unwrap().category, "no_trusted_revision");
    assert_eq!(fx.applies(), applies);
    assert_eq!(fx.trusted_json("web").unwrap(), old);

    // The same tree again: a first trust, the whole tree shown, though the
    // daemon still records the old revision.
    let id = fx.trust("web", "c").await;
    let runner = fx.submitted(runner, id).await;
    let submit = fx.lies().submits.last().unwrap().clone();
    assert_eq!(submit["scope"]["baseline"], Value::Null, "{submit}");
    assert!(submit["replaces"].is_string(), "{submit}");
    let diff = submit["display"]["diff"].as_str().unwrap();
    assert!(diff.contains("+resource \"null_resource\" \"c\""), "{diff}");
    // Kept by the daemon across a restart, before and after the approval.
    fx.restart_daemon().await;
    fx.approve(id).await;
    fx.restart_daemon().await;
    let runner = step(runner).await;
    let st = fx.status(id).await;
    assert_eq!(st.result.as_deref(), Some("trusted"), "{st:?}");
    let marked = fx.trusted_json("web").unwrap();
    assert!(marked.contains("\"verified\":true"), "{marked}");

    // The mark outlives the runner; applies work again.
    let runner = applied(&mut fx, runner, "on").await;

    // Off again, everything is as before the check.
    switch(&mut fx, TerraformCheck::Off);
    let runner = applied(&mut fx, runner, "off again").await;
    let id = fx.trust("web", "d").await;
    let (runner, st) = fx.finish(runner, id).await;
    assert_eq!(st.result.as_deref(), Some("trusted"), "{st:?}");
    let submit = fx.lies().submits.last().unwrap().clone();
    assert!(submit["scope"]["baseline"].is_string(), "{submit}");
    assert_eq!(submit.get("replaces"), None, "{submit}");
    assert!(!fx.trusted_json("web").unwrap().contains("verified"));

    // And what was trusted while it was off counts for nothing once more.
    switch(&mut fx, TerraformCheck::Required);
    drop(runner);
    let runner = fx.runner().await;
    let id = fx.apply("west").await;
    let _runner = step(runner).await;
    let st = fx.status(id).await;
    assert_eq!(st.failure.unwrap().category, "no_trusted_revision");
}

/// With the setting off, or no `[approval]` table: nothing new is sent,
/// answered or written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_the_check_off_nothing_changes() {
    for table in [true, false] {
        let mut fx = Fx::new(if table { "off" } else { "notable" }).await;
        if table {
            fx.cfg.approval.as_mut().unwrap().terraform = TerraformCheck::Off;
        } else {
            fx.cfg.approval = None;
            fx.cfg.approvers.clear();
        }
        let runner = fx.runner().await;
        let runner = fx.trusted(runner).await;
        let id = fx.apply("west").await;
        fx.lies().drop_claim_reply = true;
        let (_, st) = fx.finish(runner, id).await;
        assert_eq!(st.result.as_deref(), Some("applied"), "{st:?}");

        let lies = fx.lies();
        for claim in &lies.claims {
            assert_eq!(claim.get("approval"), None, "{claim}");
            assert_eq!(claim.get("runner_nonce"), None, "{claim}");
        }
        for submit in &lies.submits {
            assert_eq!(submit.get("checks_approval"), None, "{submit}");
            assert_eq!(submit["scope"].get("runner_nonce"), None, "{submit}");
        }
        let project = fx.cfg.state_dir.join("projects/web");
        assert!(!project.join("nonce.json").exists());
        assert!(!project.join("used-plans.json").exists());
        let saved = std::fs::read_to_string(fx.root.join("daemon/state.json")).unwrap();
        assert!(!saved.contains("checks_approval"), "{saved}");
        assert!(!saved.contains("runner_nonce"), "{saved}");
    }
}
