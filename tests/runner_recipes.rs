// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! Recipe jobs end to end through the real runner loop: the real daemon
//! (with test hooks), the runner in-process with no sandbox, a shell script
//! as the recipe's program, and approvals by a software authenticator
//! through the daemon's real ceremony (`common::softkey`), because the
//! runner checks the approver's signature itself and the test hook's
//! approval carries none. `tests/recipe_jobs.rs` plays the runner by hand;
//! here nothing does.
//!
//! Also here: what a runner with no recipes does (nothing new), and what a
//! runner with recipes does beside a daemon that does not know them.

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use shoephone::api::{ApplyBody, CATALOG_HEADER, TrustBody};
use shoephone::client::Client;
use shoephone::config::Config;
use shoephone::runner::approval::public_key_text;
use shoephone::runner::client::Fault;
use shoephone::runner::config::{
    ApprovalConfig, ApproverConfig, ProjectConfig, RecipeConfig, RunnerConfig, Source,
};
use shoephone::runner::exec;
use shoephone::runner::journal::{Journal, Unfinished, recipe_job_ids};
use shoephone::runner::run::Runner;
use shoephone::runner::state::ProjectPaths;
use shoephone::runner_auth;
use ssh_key::{LineEnding, PrivateKey};

use common::*;

const FAKE_TERRAFORM: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/fake-terraform.sh"
);
const CREATE_ONLY: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/plan/create_only.json"
);
const SCHEMA: &str = "[variables.region]\ntype = \"string\"\npattern = \"[a-z]+\"\n";
const RECIPE: &str = "dns-record-delete";

/// The recipe's program. It records that it ran, its arguments and the
/// secret it was given, prints a line (which must reach the log and nothing
/// else), and writes two result fields: one that fits, and one whose value
/// holds a no-break space, which the runner must drop.
const TOOL: &str = "#!/bin/sh\n\
printf 'call\\n' >> \"$RECORD\"\n\
for a in \"$@\"; do printf 'arg:%s\\n' \"$a\" >> \"$RECORD\"; done\n\
printf 'token:%s\\n' \"$DNS_TOKEN\" >> \"$RECORD\"\n\
printf 'PRINTED-BY-THE-COMMAND\\n'\n\
if [ -n \"$FAIL\" ]; then exit \"$FAIL\"; fi\n\
printf 'record_id=abc123\\n' >&3\n\
printf 'note=QQQ\\302\\240ZZZ\\n' >&3\n";

struct Fx {
    root: PathBuf,
    /// The daemon itself, whatever the runner is pointed at.
    base: String,
    client: Arc<Client>,
    cfg: RunnerConfig,
    key: PrivateKey,
    /// The approver's device: a software key enrolled with the daemon and,
    /// when the runner has recipes, listed in the runner's configuration.
    device: Arc<Mutex<softkey::Enrolled>>,
    _daemon: Arc<shoephone::server::Daemon>,
}

/// The `[approvers.<handle>]` table for a software key, as
/// `shoephoned devices --export-keys` would print it.
fn listed(key: &softkey::SoftKey) -> ApproverConfig {
    use ring::signature::KeyPair;
    let point = key.key.public_key().as_ref();
    ApproverConfig {
        credential_id: softkey::b64url(&key.cred_id),
        public_key: public_key_text(&point[1..33], &point[33..65]).unwrap(),
    }
}

/// The `[approval]` table that fits the test daemon.
fn approval_table() -> ApprovalConfig {
    ApprovalConfig {
        rp_id: "localhost".into(),
        origins: vec!["http://localhost".into()],
        allow_synced_credentials: false,
        max_age_minutes: 15,
        max_running_recipes: 4,
    }
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into()
}

/// The daemon's configuration: the project `web` on runner `r1`, and, when
/// asked, the recipe on the same runner.
fn daemon_config(dir: &Path, key: &PrivateKey, recipes: bool) -> Config {
    let ca_key = dir.join("user_ca");
    if !ca_key.exists() {
        shoephone::ca::UserCa::generate("test CA")
            .unwrap()
            .write_openssh_file(&ca_key)
            .unwrap();
    }
    let mut config = test_config(dir, &ca_key, None, &[("web", "r1")], &[("r1", key)]);
    if recipes {
        config.recipes.insert(
            RECIPE.to_owned(),
            shoephone::config::RecipeConfig {
                runner: "r1".into(),
                parallel: false,
            },
        );
    }
    config
}

/// The runner's `[recipes.dns-record-delete]` table. `more_env` is further
/// lines for its `[env]` table.
fn recipe_table(root: &Path, more_env: &str) -> RecipeConfig {
    let text = format!(
        "description = \"Delete one DNS record in the example zone\"\n\
         program = {program:?}\n\
         args = [\"--name\", \"{{name}}\", \"--type\", \"{{type}}\"]\n\
         user = \"recipe-dns\"\n\
         timeout_minutes = 2\n\
         [params]\n\
         name = {{ type = \"string\", pattern = \"^[a-z0-9-]{{1,40}}$\" }}\n\
         type = {{ type = \"string\", one_of = [\"A\", \"AAAA\", \"CNAME\", \"TXT\"] }}\n\
         [env]\n\
         DNS_TOKEN = {{ secret = \"dns-zone-token\" }}\n\
         RECORD = {{ value = {record:?} }}\n\
         {more_env}\
         [result]\n\
         record_id = {{ pattern = \"^[a-z0-9]{{6}}$\" }}\n\
         note = {{ pattern = \".*\" }}\n",
        program = root.join("tool").display().to_string(),
        record = root.join("recipe-record").display().to_string(),
    );
    toml::from_str(&text).unwrap()
}

impl Fx {
    /// A daemon and a runner configuration. `daemon_recipes` and
    /// `runner_recipes` say which side has the recipe configured.
    async fn new(name: &str, daemon_recipes: bool, runner_recipes: bool) -> Fx {
        let root = scratch(&format!("recipes-{name}"));
        let key = runner_key();
        let daemon_dir = root.join("daemon");
        std::fs::create_dir_all(&daemon_dir).unwrap();
        let (client, daemon) = start_config(daemon_config(&daemon_dir, &key, daemon_recipes)).await;
        let (dir, base) = (daemon_dir.clone(), client.base().to_owned());
        let device = blocking(move || softkey::enroll(&dir, &base, "test-phone")).await;
        // A runner with no recipes lists no approver: a trust and an apply
        // need none.
        let (approval, approvers) = if runner_recipes {
            (
                Some(approval_table()),
                [("phone".to_string(), listed(&device.key))].into(),
            )
        } else {
            (None, BTreeMap::new())
        };
        let key_file = root.join("runner.key");
        key.write_openssh_file(&key_file, LineEnding::LF).unwrap();
        std::fs::create_dir_all(root.join("plugins/registry/p")).unwrap();
        std::fs::write(root.join("plugins/registry/p/provider"), b"provider v1").unwrap();
        write_tool(&root, TOOL);
        // A secret command that notes each call, so a test can tell whether
        // a secret was resolved at all.
        std::fs::write(
            root.join("secret.sh"),
            format!(
                "printf '%s\\n' \"$1\" >> '{}'\nprintf 'value-of-%s\\n' \"$1\"\n",
                root.join("secret-calls").display()
            ),
        )
        .unwrap();
        let mut env = BTreeMap::new();
        env.insert(
            "FAKE_TERRAFORM_RECORD".to_string(),
            Source::Value(root.join("record").display().to_string()),
        );
        env.insert(
            "FAKE_TERRAFORM_SHOW".to_string(),
            Source::Value(CREATE_ONLY.to_string()),
        );
        let mut projects = BTreeMap::new();
        projects.insert(
            "web".to_string(),
            ProjectConfig {
                path: "infra".into(),
                terraform_version: "1.9.8".into(),
                backend_config: BTreeMap::new(),
                env,
                variables: BTreeMap::new(),
                schema_file: "shoephone-schema.toml".into(),
            },
        );
        let mut recipes = BTreeMap::new();
        if runner_recipes {
            recipes.insert(RECIPE.to_string(), recipe_table(&root, ""));
        }
        let cfg = RunnerConfig {
            name: "r1".into(),
            daemon: client.base().to_owned(),
            key: key_file,
            state_dir: root.join("state"),
            log_dir: root.join("logs"),
            log_days: 30,
            terraform: FAKE_TERRAFORM.into(),
            plugin_dir: root.join("plugins"),
            bwrap: "/usr/bin/bwrap".into(),
            review_user: "shoephone-review".into(),
            terraform_user: "shoephone-terraform".into(),
            secret_command: vec![
                "/bin/sh".into(),
                root.join("secret.sh").display().to_string(),
            ],
            secret_env: Vec::new(),
            terraform_timeout_minutes: 1,
            projects,
            recipes,
            approval,
            approvers,
        };
        exec::test_hooks_run_without_sandbox();
        Fx {
            root,
            base: client.base().to_owned(),
            client: Arc::new(client),
            cfg,
            key,
            device: Arc::new(Mutex::new(device)),
            _daemon: daemon,
        }
    }

    /// A fresh runner over this fixture's state, started up.
    async fn runner(&self) -> Runner {
        let cfg = self.cfg.clone();
        blocking(move || {
            let mut r = Runner::new(cfg).unwrap();
            r.startup().unwrap();
            r
        })
        .await
    }

    async fn get(&self, path: &str) -> Value {
        let url = format!("{}{path}", self.base);
        blocking(move || {
            agent()
                .get(&url)
                .call()
                .unwrap()
                .into_body()
                .read_json::<Value>()
                .unwrap()
        })
        .await
    }

    /// `POST /api/run`, as an agent's machine sends it. Returns the HTTP
    /// status and the answer.
    async fn run(&self, params: &str) -> (u16, Value) {
        let url = format!("{}/api/run", self.base);
        let body = json!({
            "recipe": RECIPE,
            "params": params,
            "reason": "runner recipe test: remove a stale record",
            "requester": "test",
        });
        blocking(move || {
            let resp = agent().post(&url).send_json(body).unwrap();
            let http = resp.status().as_u16();
            (http, resp.into_body().read_json::<Value>().unwrap())
        })
        .await
    }

    /// File a recipe request that must be accepted; returns its id.
    async fn filed(&self, params: &str) -> u64 {
        let (http, v) = self.run(params).await;
        assert_eq!(http, 200, "{v}");
        v["id"].as_u64().unwrap()
    }

    async fn status(&self, id: u64) -> Value {
        self.get(&format!("/api/job/{id}")).await
    }

    /// Approves job `id` as the approver's device does: the daemon's real
    /// ceremony, signed by the enrolled software key.
    async fn approve(&self, id: u64) {
        let (device, base) = (self.device.clone(), self.base.clone());
        blocking(move || device.lock().unwrap().approve(&base, id)).await;
    }

    /// Marks job `id` approved with no device and no signature, through the
    /// test hook: what a daemon under someone else's control can do.
    async fn approve_by_hook(&self, id: u64) {
        let url = format!("{}/api/test/approve_job", self.base);
        blocking(move || {
            let resp = agent().post(&url).send_json(json!({ "id": id })).unwrap();
            assert_eq!(resp.status().as_u16(), 200);
        })
        .await;
    }

    /// The ledger kinds recorded for job `id`, oldest first.
    async fn ledger_kinds(&self, id: u64) -> Vec<String> {
        let ledger = self.get("/api/ledger?limit=500").await;
        let mut lines: Vec<(u64, String)> = ledger
            .as_array()
            .unwrap()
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

    /// The names `GET /api/recipes` lists.
    async fn listed(&self) -> Vec<String> {
        self.get("/api/recipes").await["recipes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["name"].as_str().unwrap().to_owned())
            .collect()
    }

    /// What the recipe's program recorded: one line per fact.
    fn recipe_record(&self) -> String {
        std::fs::read_to_string(self.root.join("recipe-record")).unwrap_or_default()
    }

    fn secret_calls(&self) -> String {
        std::fs::read_to_string(self.root.join("secret-calls")).unwrap_or_default()
    }

    /// The recipe's journals: one per job since several recipes run at
    /// once (M7), and the single one a runner from before that kept.
    fn recipe_journal(&self) -> RecipeJournals {
        RecipeJournals {
            recipe: ProjectPaths::for_recipe(&self.cfg.state_dir, RECIPE).unwrap(),
            state_dir: self.cfg.state_dir.clone(),
        }
    }

    /// The jobs of the recipe that have a state directory now.
    fn recipe_jobs(&self) -> Vec<u64> {
        let recipe = ProjectPaths::for_recipe(&self.cfg.state_dir, RECIPE).unwrap();
        let (ids, stray) = recipe_job_ids(&recipe).unwrap();
        assert!(stray.is_empty(), "{stray:?}");
        ids
    }

    /// The state directory of the one job of the recipe that has one now.
    fn recipe_job(&self) -> ProjectPaths {
        let ids = self.recipe_jobs();
        assert_eq!(ids.len(), 1, "one job has state: {ids:?}");
        ProjectPaths::for_recipe_job(&self.cfg.state_dir, RECIPE, ids[0]).unwrap()
    }

    fn recipe_log(&self, id: u64) -> String {
        std::fs::read_to_string(self.cfg.log_dir.join(RECIPE).join(format!("{id}.log")))
            .unwrap_or_default()
    }

    fn assert_no_job_dirs(&self) {
        let left: Vec<_> = std::fs::read_dir(self.cfg.state_dir.join("jobs"))
            .map(|d| d.filter_map(|e| e.ok()).map(|e| e.path()).collect())
            .unwrap_or_default();
        assert!(left.is_empty(), "job directories left: {left:?}");
    }

    /// Whether the answer to a signed poll as `r1` carries the catalog
    /// header, that is, whether the daemon is asking for a catalog. The poll
    /// is sent by the test and not by the runner under test.
    async fn daemon_wants_a_catalog(&self) -> bool {
        let (base, key) = (self.base.clone(), self.key.clone());
        blocking(move || {
            let (path, body) = ("/api/runner/poll", b"{}");
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let nonce = format!(
                "probe-{ts}-{}",
                ssh_key::rand_core::RngCore::next_u64(&mut ssh_key::rand_core::OsRng)
            );
            let msg = runner_auth::canonical("POST", path, body, None, ts, &nonce);
            let sig = runner_auth::sign(&key, &msg).unwrap();
            let resp = agent()
                .post(format!("{base}{path}"))
                .header(runner_auth::RUNNER_HEADER, "r1")
                .header(runner_auth::SIGNATURE_HEADER, sig)
                .header("shoephone-runner-timestamp", ts.to_string())
                .header("shoephone-runner-nonce", nonce)
                .send(&body[..])
                .unwrap();
            assert_eq!(resp.status().as_u16(), 200);
            resp.headers().get(CATALOG_HEADER).is_some()
        })
        .await
    }

    async fn trust(&self) -> u64 {
        let files = [
            (
                "infra/main.tf",
                "variable \"region\" {}\nresource \"null_resource\" \"c\" {}\n",
            ),
            ("infra/shoephone-schema.toml", SCHEMA),
        ];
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
        let archive = tar.into_inner().unwrap().finish().unwrap();
        let body = TrustBody {
            project: "web".into(),
            archive: STANDARD.encode(archive),
            reason: "runner recipe test: trust".into(),
            requester: "test".into(),
            context: None,
        };
        let c = self.client.clone();
        blocking(move || c.trust(&body)).await.unwrap().id
    }

    /// A trust and then an apply, each driven to its end through `runner`:
    /// the existing service, start to finish.
    async fn trust_then_apply(&self, runner: Runner) -> Runner {
        let id = self.trust().await;
        let runner = step(runner).await;
        assert_eq!(self.status(id).await["state"], "waiting");
        self.approve(id).await;
        let runner = step(runner).await;
        assert_eq!(self.status(id).await["result"], "trusted");

        let body = ApplyBody {
            project: "web".into(),
            manifest: r#"{"region":"west"}"#.into(),
            allow_destroy: false,
            reason: "runner recipe test: apply".into(),
            requester: "test".into(),
            context: None,
        };
        let c = self.client.clone();
        let id = blocking(move || c.apply(&body)).await.unwrap().id;
        let runner = step(runner).await;
        assert_eq!(self.status(id).await["state"], "waiting");
        self.approve(id).await;
        let runner = step(runner).await;
        let st = self.status(id).await;
        assert_eq!(st["result"], "applied", "{st}");
        let record = std::fs::read_to_string(self.root.join("record")).unwrap();
        assert_eq!(record.matches("arg:apply").count(), 1, "{record}");
        runner
    }
}

/// What the tests read of the recipe's journals. An entry is looked for in
/// every job's journal and in the one a runner from before M7 kept; the
/// tests that write an entry by hand write that older one, as such a runner
/// would have left it, so they also show that it is still recovered.
struct RecipeJournals {
    recipe: ProjectPaths,
    state_dir: PathBuf,
}

impl RecipeJournals {
    fn all(&self) -> Vec<Journal> {
        let (ids, _) = recipe_job_ids(&self.recipe).unwrap();
        let mut all = vec![Journal::new(&self.recipe)];
        for id in ids {
            let job = ProjectPaths::for_recipe_job(&self.state_dir, RECIPE, id).unwrap();
            all.push(Journal::new(&job));
        }
        all
    }

    /// The first open entry in any of them.
    fn unfinished(&self) -> std::io::Result<Option<Unfinished>> {
        for journal in self.all() {
            if let Some(open) = journal.unfinished()? {
                return Ok(Some(open));
            }
        }
        Ok(None)
    }

    fn reported_run(&self) -> std::io::Result<Option<shoephone::api::RunView>> {
        for journal in self.all() {
            if let Some(run) = journal.reported_run()? {
                return Ok(Some(run));
            }
        }
        Ok(None)
    }

    fn claim(&self, job: u64, kind: &str) -> std::io::Result<()> {
        Journal::new(&self.recipe).claim(job, kind)
    }

    fn begin_recipe(&self, job: u64) -> std::io::Result<()> {
        Journal::new(&self.recipe).begin_recipe(job)
    }
}

fn write_tool(root: &Path, text: &str) {
    use std::os::unix::fs::PermissionsExt;
    let tool = root.join("tool");
    std::fs::write(&tool, text).unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// One pass of the loop, and then the end of whatever recipe that pass
/// started: since M7 a claimed recipe runs on a worker thread and its
/// result is sent at the start of the next pass. `test_hooks_settle` waits
/// for the worker and does that sending, without polling again.
async fn step(mut runner: Runner) -> Runner {
    blocking(move || {
        runner.step().unwrap();
        runner.test_hooks_settle().unwrap();
        runner
    })
    .await
}

/// [`step`], returning what the pass returned, or what sending the results
/// of the recipes it started returned.
async fn try_step(mut runner: Runner) -> (Runner, Result<(), String>) {
    blocking(move || {
        let r = runner.step().and_then(|()| runner.test_hooks_settle());
        (runner, r)
    })
    .await
}

/// One pass of the loop and nothing more: a recipe it started is left
/// running on its worker.
async fn pass(mut runner: Runner) -> Runner {
    blocking(move || {
        runner.step().unwrap();
        runner
    })
    .await
}

const PARAMS: &str = "name=stale-host\ntype=A\n";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recipe_runs_from_request_to_ran_and_the_declared_field_arrives() {
    let fx = Fx::new("e2e", true, true).await;
    // Before the runner starts nothing can be asked for: no catalog.
    assert!(fx.listed().await.is_empty());
    let (http, refused) = fx.run(PARAMS).await;
    assert_eq!(
        (http, refused["code"].as_str()),
        (409, Some("recipe_unavailable"))
    );

    // The runner uploads its catalog at start, and the recipe is listed
    // with what the runner's configuration says and no secret.
    let runner = fx.runner().await;
    let recipes = fx.get("/api/recipes").await;
    let listed = &recipes["recipes"][0];
    assert_eq!(listed["name"], RECIPE);
    assert_eq!(
        listed["description"],
        "Delete one DNS record in the example zone"
    );
    assert_eq!(
        listed["timeout_minutes"], 2,
        "B14: the timeout is in the catalog"
    );
    assert_eq!(listed["params"][0]["name"], "name");
    assert_eq!(
        listed["params"][1]["one_of"],
        json!(["A", "AAAA", "CNAME", "TXT"])
    );
    let text = recipes.to_string();
    for absent in [
        "dns-zone-token",
        "DNS_TOKEN",
        "value-of",
        "/tool",
        "recipe-dns",
    ] {
        assert!(
            !text.contains(absent),
            "{absent} in the recipe list: {text}"
        );
    }
    assert!(!fx.daemon_wants_a_catalog().await);

    let id = fx.filed(PARAMS).await;
    let runner = step(runner).await;
    let st = fx.status(id).await;
    assert_eq!(st["state"], "waiting", "{st}");
    assert_eq!(fx.recipe_record(), "", "nothing runs before the approval");
    assert_eq!(
        fx.secret_calls(),
        "",
        "no secret is resolved before the claim"
    );

    // What the approver is shown: the rendered arguments, whose digest is
    // the signed one, the description and the secret's name.
    let job = fx.get("/api/pending").await["job"].clone();
    assert_eq!(job["id"], json!(id));
    assert_eq!(job["kind"], "recipe");
    assert_eq!(job["scope"]["recipe"], RECIPE);
    assert_eq!(job["scope"]["tree"], Value::Null);
    let shown = &job["display"]["recipe"];
    assert_eq!(
        shown["args"],
        json!(["--name", "stale-host", "--type", "A"])
    );
    assert_eq!(
        shown["description"],
        "Delete one DNS record in the example zone"
    );
    assert_eq!(shown["secrets"], json!(["dns-zone-token"]));
    let args: Vec<String> = serde_json::from_value(shown["args"].clone()).unwrap();
    assert_eq!(
        job["scope"]["args"],
        json!(shoephone::runner::recipe::args_digest(&args))
    );
    assert_eq!(job["scope"]["runner_nonce"].as_str().unwrap().len(), 64);

    fx.approve(id).await;
    let _runner = step(runner).await;
    let st = fx.status(id).await;
    assert_eq!(st["state"], "done", "{st}");
    assert_eq!(st["result"], "ran", "{st}");
    assert_eq!(st["run"]["exit_status"], 0);
    assert!(st["run"]["duration_ms"].is_u64());
    // The declared field that fits arrives. The one whose value holds a
    // no-break space is dropped by the runner, so the finish was accepted
    // (B20): the daemon would have refused the whole report for it.
    assert_eq!(st["run"]["fields"], json!({ "record_id": "abc123" }));

    // The command ran once, with the approved arguments and the secret.
    assert_eq!(
        fx.recipe_record(),
        "call\narg:--name\narg:stale-host\narg:--type\narg:A\ntoken:value-of-dns-zone-token\n"
    );
    assert_eq!(
        fx.secret_calls(),
        "dns-zone-token\n",
        "resolved once, after the claim"
    );
    // What it printed is in the runner's log and in nothing the agent or
    // the ledger can read.
    assert!(fx.recipe_log(id).contains("PRINTED-BY-THE-COMMAND"));
    let ledger = fx.get("/api/ledger?limit=500").await.to_string();
    for text in [st.to_string(), ledger] {
        for absent in ["PRINTED-BY-THE-COMMAND", "value-of", "stale-host", "QQQ"] {
            assert!(!text.contains(absent), "{absent} in {text}");
        }
    }
    assert_eq!(
        fx.ledger_kinds(id).await,
        [
            "recipe_requested",
            "recipe_started",
            "recipe_waiting",
            "job_approved",
            "recipe_ran"
        ]
    );
    // Nothing is left open or behind.
    assert_eq!(fx.recipe_journal().unfinished().unwrap(), None);
    assert!(
        fx.cfg
            .state_dir
            .join("recipes")
            .join(RECIPE)
            .join("jobs")
            .is_dir(),
        "the recipe's journals are its own, one directory per job"
    );
    assert!(fx.recipe_jobs().is_empty(), "and the job's is gone with it");
    assert!(!fx.cfg.state_dir.join("projects").join(RECIPE).exists());
    fx.assert_no_job_dirs();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bad_parameter_ends_refused_with_no_strike() {
    let fx = Fx::new("badparam", true, true).await;
    let mut runner = fx.runner().await;
    // Each is refused by the runner before anyone is asked, names the
    // parameter and never the value, and costs nothing: the next request
    // is filed at once.
    // Four requests, and a fifth below: the hourly cap is six.
    let cases = [
        (
            "name=NOT_ALLOWED\ntype=A\n",
            "param_constraint",
            json!(["name"]),
        ),
        ("name=stale-host\n", "param_missing", json!(["type"])),
        (
            "name=stale-host\ntype=A\nextra=1\n",
            "param_unknown",
            json!(["extra"]),
        ),
        (
            "name=stale-host\nname=other\ntype=A\n",
            "param_duplicate",
            json!(["name"]),
        ),
    ];
    for (params, category, names) in cases {
        let id = fx.filed(params).await;
        runner = step(runner).await;
        let st = fx.status(id).await;
        assert_eq!(st["state"], "done", "{params:?}: {st}");
        assert_eq!(st["result"], "refused", "{params:?}: {st}");
        assert_eq!(st["failure"]["category"], category, "{params:?}");
        assert_eq!(st["failure"]["addresses"], names, "{params:?}");
        assert_eq!(st["failure"]["detail"], Value::Null, "{params:?}");
        assert!(!st.to_string().contains("NOT_ALLOWED"), "{st}");
        assert_eq!(
            fx.ledger_kinds(id).await,
            ["recipe_requested", "recipe_started", "plan_refused"],
            "the approver was never asked"
        );
    }
    assert_eq!(fx.recipe_record(), "", "nothing ran");
    assert_eq!(fx.secret_calls(), "", "no secret was resolved");
    fx.assert_no_job_dirs();
    // No strike: a good request goes straight through to the approver.
    let id = fx.filed(PARAMS).await;
    let _runner = step(runner).await;
    assert_eq!(fx.status(id).await["state"], "waiting");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_argument_that_is_not_printable_ascii_is_refused_by_the_runner() {
    let mut fx = Fx::new("ascii", true, true).await;
    // A recipe whose parameter takes any text.
    let mut table = recipe_table(&fx.root, "");
    table.params.get_mut("name").unwrap().pattern = Some(".*".into());
    fx.cfg.recipes.insert(RECIPE.to_string(), table);
    let runner = fx.runner().await;
    let id = fx.filed("name=caf\u{e9}\ntype=A\n").await;
    let runner = step(runner).await;
    let st = fx.status(id).await;
    // The runner's own refusal, by name, and not the daemon refusing the
    // display (which would read `submit_refused`).
    assert_eq!(st["result"], "refused", "{st}");
    assert_eq!(st["failure"]["category"], "param_not_ascii");
    assert_eq!(st["failure"]["addresses"], json!(["name"]));
    assert!(!st.to_string().contains("caf"), "{st}");
    // No strike.
    let id = fx.filed(PARAMS).await;
    let _runner = step(runner).await;
    assert_eq!(fx.status(id).await["state"], "waiting");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_definition_changed_between_submit_and_claim_runs_nothing() {
    let fx = Fx::new("changed", true, true).await;
    let runner = fx.runner().await;
    let id = fx.filed(PARAMS).await;
    let runner = step(runner).await;
    assert_eq!(fx.status(id).await["state"], "waiting");
    fx.approve(id).await;
    // The program is replaced after the approver signed its digest.
    write_tool(&fx.root, "#!/bin/sh\nprintf 'REPLACED\\n' >> \"$RECORD\"\n");
    let _runner = step(runner).await;
    let st = fx.status(id).await;
    assert_eq!(st["state"], "done", "{st}");
    assert_eq!(st["result"], "recipe_failed", "{st}");
    assert_eq!(st["failure"]["category"], "recipe_changed");
    assert_eq!(st["failure"]["addresses"], json!([]));
    assert_eq!(st["failure"]["detail"], Value::Null);
    assert!(st.get("run").is_none(), "nothing was started: {st}");
    assert_eq!(fx.recipe_record(), "", "neither program ran");
    // B9: refused at the claim, before any secret is resolved.
    assert_eq!(fx.secret_calls(), "");
    assert_eq!(
        fx.ledger_kinds(id).await,
        [
            "recipe_requested",
            "recipe_started",
            "recipe_waiting",
            "job_approved",
            "recipe_failed"
        ]
    );
    assert_eq!(fx.recipe_journal().unfinished().unwrap(), None);
    fx.assert_no_job_dirs();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_command_that_fails_reports_its_status_and_no_field() {
    let mut fx = Fx::new("fails", true, true).await;
    fx.cfg.recipes.insert(
        RECIPE.to_string(),
        recipe_table(&fx.root, "FAIL = { value = \"7\" }\n"),
    );
    let runner = fx.runner().await;
    let id = fx.filed(PARAMS).await;
    let runner = step(runner).await;
    fx.approve(id).await;
    let _runner = step(runner).await;
    let st = fx.status(id).await;
    assert_eq!(st["result"], "recipe_failed", "{st}");
    assert_eq!(st["failure"]["category"], "exit_status");
    assert_eq!(st["failure"]["detail"], "7");
    assert_eq!(st["failure"]["addresses"], json!([]));
    assert_eq!(st["run"]["exit_status"], 7);
    assert_eq!(st["run"]["fields"], json!({}));
    assert_eq!(fx.recipe_record().matches("call\n").count(), 1);
    assert!(!st.to_string().contains("PRINTED-BY-THE-COMMAND"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_claim_reply_runs_nothing_because_the_approval_went_with_it() {
    // Before the runner checked approvals, a claim whose answer was lost
    // still ran the recipe once the daemon showed the job claimed. The
    // approval travels in that answer and the daemon hands it out once, so
    // now there is nothing to check and nothing runs.
    let fx = Fx::new("lostclaim", true, true).await;
    let runner = fx.runner().await;
    let id = fx.filed(PARAMS).await;
    let runner = step(runner).await;
    fx.approve(id).await;
    runner.test_hooks_fault("/api/runner/claim", Fault::LoseReply);
    let (runner, r) = try_step(runner).await;
    assert!(r.is_err(), "the lost reply is an error to back off on");
    assert_eq!(fx.status(id).await["state"], "claimed");
    assert_eq!(
        fx.recipe_record(),
        "",
        "not run on a claim it cannot confirm"
    );
    assert_eq!(
        fx.recipe_journal().unfinished().unwrap(),
        Some(Unfinished::Claimed {
            job: id,
            kind: "recipe".into()
        }),
        "the claim is journaled before it is sent"
    );
    let runner = step(runner).await;
    assert_unverified(&fx, id).await;
    assert_eq!(fx.recipe_journal().unfinished().unwrap(), None);
    // The recipe is not blocked: the next request runs.
    let id = fx.filed(PARAMS).await;
    let runner = step(runner).await;
    fx.approve(id).await;
    let _runner = step(runner).await;
    assert_eq!(fx.status(id).await["result"], "ran");
    assert_eq!(fx.recipe_record().matches("call\n").count(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_result_cut_off_before_finish_is_resent_at_startup_with_its_fields() {
    let fx = Fx::new("resend", true, true).await;
    let runner = fx.runner().await;
    let id = fx.filed(PARAMS).await;
    let runner = step(runner).await;
    fx.approve(id).await;
    runner.test_hooks_fault("/api/runner/finish", Fault::Unreachable);
    let (runner, r) = try_step(runner).await;
    assert!(r.is_err());
    // The command ran; the runner dies with the result unsent.
    drop(runner);
    assert_eq!(fx.status(id).await["state"], "claimed");
    let journal = fx.recipe_journal();
    assert_eq!(
        journal.unfinished().unwrap(),
        Some(Unfinished::Reporting {
            job: id,
            result: "ran".into(),
            failure: None,
        })
    );
    assert_eq!(
        journal.reported_run().unwrap().unwrap().fields["record_id"],
        "abc123",
        "the run report is journaled with the result"
    );

    let _runner = fx.runner().await;
    let st = fx.status(id).await;
    assert_eq!(st["result"], "ran", "{st}");
    assert_eq!(st["run"]["fields"], json!({ "record_id": "abc123" }));
    assert_eq!(
        fx.recipe_record().matches("call\n").count(),
        1,
        "delivered again, not run again"
    );
    assert_eq!(journal.unfinished().unwrap(), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_reports_each_open_recipe_claim_and_runs_nothing() {
    let fx = Fx::new("restart", true, true).await;
    // An approval with the runner gone: it restarted after the submit.
    let runner = fx.runner().await;
    let id = fx.filed(PARAMS).await;
    let runner = step(runner).await;
    fx.approve(id).await;
    drop(runner);
    let runner = fx.runner().await;
    let runner = step(runner).await;
    let st = fx.status(id).await;
    assert_eq!(st["result"], "recipe_failed", "{st}");
    assert_eq!(st["failure"]["category"], "plan_lost");
    assert_eq!(fx.recipe_record(), "", "nothing ran");
    drop(runner);

    // A claim journaled and nothing started: a failed run that ran nothing.
    let id = fx.filed(PARAMS).await;
    let runner = fx.runner().await;
    let runner = step(runner).await;
    fx.approve(id).await;
    runner.test_hooks_fault("/api/runner/claim", Fault::LoseReply);
    let (runner, r) = try_step(runner).await;
    assert!(r.is_err());
    drop(runner);
    assert_eq!(fx.status(id).await["state"], "claimed");
    let _runner = fx.runner().await;
    let st = fx.status(id).await;
    assert_eq!(st["result"], "recipe_failed", "{st}");
    assert_eq!(st["failure"]["category"], "runner_restarted");
    assert_eq!(fx.recipe_record(), "", "nothing ran");
    assert_eq!(fx.recipe_journal().unfinished().unwrap(), None);

    // A command that started and never returned: nobody can say what it
    // did, so the outcome is unknown. The daemon gets a ledger line for it
    // even for a job it does not know.
    fx.recipe_journal().claim(9_999, "recipe").unwrap();
    fx.recipe_journal().begin_recipe(9_999).unwrap();
    let _runner = fx.runner().await;
    assert_eq!(fx.recipe_journal().unfinished().unwrap(), None);
    let ledger = fx.get("/api/ledger?limit=500").await;
    assert!(
        ledger
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "outcome_unknown" && e["id"] == json!(9_999)),
        "{ledger}"
    );
    assert_eq!(fx.recipe_record(), "", "nothing was run again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trust_and_apply_run_beside_a_configured_recipe() {
    // Rollout rule 5's other half: with recipes configured on both sides, a
    // Terraform job goes through the loop as it did, before and after a
    // recipe job.
    let fx = Fx::new("beside", true, true).await;
    let runner = fx.runner().await;
    let runner = fx.trust_then_apply(runner).await;
    let id = fx.filed(PARAMS).await;
    let runner = step(runner).await;
    fx.approve(id).await;
    let _runner = step(runner).await;
    assert_eq!(fx.status(id).await["result"], "ran");
    // The project's journal and state are where they were; the recipe's
    // are apart from them.
    let project = fx.cfg.state_dir.join("projects/web");
    assert!(project.join("journal.json").is_file());
    assert!(project.join("applied.json").is_file());
    assert!(!fx.cfg.state_dir.join("recipes/web").exists());
    assert!(!fx.cfg.state_dir.join("projects").join(RECIPE).exists());
}

// ---------------------------------------------------------------------
// Rollout rule 2: recipes are inert until configured

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_runner_with_no_recipes_sends_no_catalog_and_behaves_as_before() {
    // The daemon has a recipe configured for this runner, so it asks for a
    // catalog on every poll. The runner has no `[recipes]` table.
    let fx = Fx::new("inert", true, false).await;
    assert!(fx.daemon_wants_a_catalog().await);
    let runner = fx.runner().await;
    let runner = fx.trust_then_apply(runner).await;
    // After a start, a trust and an apply (five polls), the daemon still
    // holds no catalog from this runner: not even an empty one was sent,
    // which would have stopped it asking.
    assert!(fx.daemon_wants_a_catalog().await);
    assert!(fx.listed().await.is_empty());
    let (http, refused) = fx.run(PARAMS).await;
    assert_eq!(
        (http, refused["code"].as_str()),
        (409, Some("recipe_unavailable"))
    );
    // Nothing recipe-shaped was created on the runner.
    assert!(!fx.cfg.state_dir.join("recipes").exists());
    drop(runner);
}

// ---------------------------------------------------------------------
// Rollout rule 3: a runner that knows recipes beside a daemon that does not

/// A stand-in placed between the runner and the real daemon. In `older`
/// mode it is what a daemon from before recipes looks like from the runner:
/// `POST /api/runner/recipes` is not a route (404, as the web framework
/// answers for any path it does not have) and no answer carries the catalog
/// header. Every other request is passed to the real daemon unchanged, so
/// the trust and apply paths are the real ones. In either mode it counts
/// catalog uploads, and the daemon behind it can be swapped.
#[derive(Clone)]
struct Between {
    upstream: Arc<Mutex<String>>,
    uploads: Arc<AtomicUsize>,
    older: bool,
    /// Answer the next claim with a scope whose arguments digest is not the
    /// one submitted, as a daemon under someone else's control could.
    swap_claim: Arc<std::sync::atomic::AtomicBool>,
    /// Pass the next claim on to the daemon and lose its answer: the runner
    /// gets a 503 for a claim that did arrive.
    drop_claim_reply: Arc<std::sync::atomic::AtomicBool>,
    /// Hand out every polled job under this kind, whatever kind it is, as a
    /// daemon that pairs kinds and names wrongly could.
    poll_kind: Arc<Mutex<Option<&'static str>>>,
    /// Every claim the daemon answered with 200, as the daemon answered it.
    claims: Arc<Mutex<Vec<Value>>>,
    /// While set, every claim's answer has its `approval` replaced by this,
    /// or taken away when this is `null`: what a daemon that lies about an
    /// approval, or one from before approvals were forwarded, hands over.
    claim_approval: Arc<Mutex<Option<Value>>>,
    /// Set this member of the next claim's answer to this value.
    claim_member: Arc<Mutex<Option<(&'static str, Value)>>>,
}

async fn pass_on(State(b): State<Between>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let bytes: Bytes = axum::body::to_bytes(body, 64 * 1024 * 1024).await.unwrap();
    let path = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str().to_owned())
        .unwrap_or_default();
    if parts.uri.path() == "/api/runner/recipes" {
        b.uploads.fetch_add(1, Ordering::SeqCst);
        if b.older {
            return Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Body::empty())
                .unwrap();
        }
    }
    let url = format!("{}{path}", b.upstream.lock().unwrap());
    let swap =
        parts.uri.path() == "/api/runner/claim" && b.swap_claim.swap(false, Ordering::SeqCst);
    let get = parts.method == axum::http::Method::GET;
    let headers: Vec<(String, String)> = parts
        .headers
        .iter()
        .filter(|(k, _)| k.as_str().starts_with("shoephone-") || k.as_str() == "content-type")
        .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap().to_owned()))
        .collect();
    let (status, wanted, answer) = blocking(move || {
        let resp = if get {
            let mut r = agent().get(&url);
            for (k, v) in &headers {
                r = r.header(k, v);
            }
            r.call().unwrap()
        } else {
            let mut r = agent().post(&url);
            for (k, v) in &headers {
                r = r.header(k, v);
            }
            r.send(&bytes[..]).unwrap()
        };
        let status = resp.status().as_u16();
        let wanted = resp
            .headers()
            .get(CATALOG_HEADER)
            .map(|v| v.to_str().unwrap().to_owned());
        (status, wanted, resp.into_body().read_to_vec().unwrap())
    })
    .await;
    if parts.uri.path() == "/api/runner/claim" && b.drop_claim_reply.swap(false, Ordering::SeqCst) {
        return Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .body(Body::empty())
            .unwrap();
    }
    let relabel = *b.poll_kind.lock().unwrap();
    let answer = match relabel {
        Some(kind) if parts.uri.path() == "/api/runner/poll" && status == 200 => {
            let mut job: Value = serde_json::from_slice(&answer).unwrap();
            if job.is_object() {
                job["kind"] = json!(kind);
            }
            serde_json::to_vec(&job).unwrap()
        }
        _ => answer,
    };
    let answer = if parts.uri.path() == "/api/runner/claim" && status == 200 {
        let mut reply: Value = serde_json::from_slice(&answer).unwrap();
        b.claims.lock().unwrap().push(reply.clone());
        match b.claim_approval.lock().unwrap().clone() {
            Some(Value::Null) => {
                reply.as_object_mut().unwrap().remove("approval");
            }
            Some(other) => reply["approval"] = other,
            None => {}
        }
        if let Some((member, value)) = b.claim_member.lock().unwrap().take() {
            reply[member] = value;
        }
        serde_json::to_vec(&reply).unwrap()
    } else {
        answer
    };
    let answer = if swap && status == 200 {
        let mut scope: Value = serde_json::from_slice(&answer).unwrap();
        scope["args"] = json!("f".repeat(64));
        serde_json::to_vec(&scope).unwrap()
    } else {
        answer
    };
    let mut out = Response::builder().status(status);
    if let Some(wanted) = wanted.filter(|_| !b.older) {
        out = out.header(CATALOG_HEADER, wanted);
    }
    out.body(Body::from(answer)).unwrap()
}

/// Starts a [`Between`] in front of `upstream` and returns it with its URL.
async fn between(upstream: &str, older: bool) -> (Between, String) {
    let b = Between {
        upstream: Arc::new(Mutex::new(upstream.to_owned())),
        uploads: Arc::new(AtomicUsize::new(0)),
        older,
        swap_claim: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        drop_claim_reply: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        poll_kind: Arc::new(Mutex::new(None)),
        claims: Arc::new(Mutex::new(Vec::new())),
        claim_approval: Arc::new(Mutex::new(None)),
        claim_member: Arc::new(Mutex::new(None)),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = axum::Router::new().fallback(pass_on).with_state(b.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (b, url)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_daemon_that_does_not_know_recipes_is_carried_on_without() {
    // The daemon behind has no `[recipes]` table; the stand-in takes away
    // the route and the header, the two things a newer daemon has.
    let mut fx = Fx::new("olderdaemon", false, true).await;
    let (b, url) = between(&fx.base, true).await;
    fx.cfg.daemon = url;
    // The runner starts: its one upload is answered 404 and it carries on.
    let runner = fx.runner().await;
    assert_eq!(b.uploads.load(Ordering::SeqCst), 1);
    // Trust and apply work, through the same loop.
    let runner = fx.trust_then_apply(runner).await;
    let _runner = step(runner).await;
    assert_eq!(
        b.uploads.load(Ordering::SeqCst),
        1,
        "it does not ask a daemon that cannot answer again"
    );
    assert!(!fx.cfg.state_dir.join("recipes").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_catalog_is_sent_again_when_the_daemon_asks() {
    let mut fx = Fx::new("asked", true, true).await;
    let (b, url) = between(&fx.base, false).await;
    fx.cfg.daemon = url;
    let runner = fx.runner().await;
    assert_eq!(b.uploads.load(Ordering::SeqCst), 1, "once at start");
    assert_eq!(fx.listed().await, [RECIPE]);
    let runner = step(runner).await;
    assert_eq!(b.uploads.load(Ordering::SeqCst), 1, "not again unasked");

    // The daemon restarts and forgets the catalog, which lives in memory.
    let (client, daemon) =
        start_config(daemon_config(&fx.root.join("daemon"), &fx.key, true)).await;
    *b.upstream.lock().unwrap() = client.base().to_owned();
    fx.base = client.base().to_owned();
    fx.client = Arc::new(client);
    fx._daemon = daemon;
    assert!(fx.listed().await.is_empty());
    assert!(fx.daemon_wants_a_catalog().await);

    // The next poll's answer asks, and the runner answers at once.
    let runner = step(runner).await;
    assert_eq!(b.uploads.load(Ordering::SeqCst), 2);
    assert_eq!(fx.listed().await, [RECIPE]);
    assert!(!fx.daemon_wants_a_catalog().await);
    let runner = step(runner).await;
    assert_eq!(b.uploads.load(Ordering::SeqCst), 2);

    // An upload that cannot be sent is tried again on the next pass, and
    // does not fail the pass: a trust is planned on the very pass whose
    // upload fails a second time.
    drop(runner);
    let cfg = fx.cfg.clone();
    let mut runner = blocking(move || Runner::new(cfg).unwrap()).await;
    runner.test_hooks_fault("/api/runner/recipes", Fault::Unreachable);
    runner.test_hooks_fault("/api/runner/recipes", Fault::Unreachable);
    let runner = blocking(move || {
        runner.startup().unwrap();
        runner
    })
    .await;
    assert_eq!(b.uploads.load(Ordering::SeqCst), 2, "the upload never left");
    let id = fx.trust().await;
    let runner = step(runner).await;
    assert_eq!(b.uploads.load(Ordering::SeqCst), 2, "nor did the second");
    assert_eq!(
        fx.status(id).await["state"],
        "waiting",
        "the trust was planned and submitted on that pass"
    );
    fx.approve(id).await;
    let _runner = step(runner).await;
    assert_eq!(b.uploads.load(Ordering::SeqCst), 3, "sent on the next pass");
    assert_eq!(fx.status(id).await["result"], "trusted");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_claim_that_hands_back_another_scope_runs_nothing() {
    let mut fx = Fx::new("swapped", true, true).await;
    let (b, url) = between(&fx.base, false).await;
    fx.cfg.daemon = url;
    let runner = fx.runner().await;
    let id = fx.filed(PARAMS).await;
    let runner = step(runner).await;
    fx.approve(id).await;
    // The claim's answer names other arguments than the ones submitted.
    b.swap_claim.store(true, Ordering::SeqCst);
    let _runner = step(runner).await;
    let st = fx.status(id).await;
    assert_eq!(st["result"], "recipe_failed", "{st}");
    assert_eq!(st["failure"]["category"], "scope_mismatch");
    assert_eq!(fx.recipe_record(), "", "nothing ran");
    assert_eq!(fx.secret_calls(), "", "no secret was resolved");
    fx.assert_no_job_dirs();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_result_the_restarted_daemon_forgot_is_ledgered_outcome_unknown() {
    let mut fx = Fx::new("forgotten", true, true).await;
    let runner = fx.runner().await;
    let id = fx.filed(PARAMS).await;
    let runner = step(runner).await;
    fx.approve(id).await;
    // The command runs; its finish never arrives, and the daemon restarts.
    runner.test_hooks_fault("/api/runner/finish", Fault::Unreachable);
    let (runner, r) = try_step(runner).await;
    assert!(r.is_err());
    assert_eq!(fx.recipe_record().matches("call\n").count(), 1);
    drop(runner);
    let (client, daemon) =
        start_config(daemon_config(&fx.root.join("daemon"), &fx.key, true)).await;
    fx.base = client.base().to_owned();
    fx.cfg.daemon = fx.base.clone();
    fx.client = Arc::new(client);
    fx._daemon = daemon;

    let _runner = fx.runner().await;
    assert_eq!(
        fx.recipe_journal().unfinished().unwrap(),
        None,
        "delivered, then closed"
    );
    let ledger = fx.get("/api/ledger?limit=500").await;
    assert!(
        ledger
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "outcome_unknown" && e["id"] == json!(id)),
        "{ledger}"
    );
    assert_eq!(
        fx.recipe_record().matches("call\n").count(),
        1,
        "nothing was run again"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_start_is_journaled_before_the_command_runs() {
    // The command reads the recipe's journal while it runs: the entry must
    // already say the command started, so that a runner that dies now
    // reports an unknown outcome and not "nothing ran".
    let mut fx = Fx::new("begin", true, true).await;
    // The job's journal is in a directory named for the job, as the job
    // directory the command runs in is.
    let jobs = fx.cfg.state_dir.join("recipes").join(RECIPE).join("jobs");
    fx.cfg.recipes.insert(
        RECIPE.to_string(),
        recipe_table(
            &fx.root,
            &format!("JOBS = {{ value = {:?} }}\n", jobs.display().to_string()),
        ),
    );
    write_tool(
        &fx.root,
        "#!/bin/sh\nprintf 'journal:' >> \"$RECORD\"\n\
         /bin/cat \"$JOBS/${PWD##*/}/journal.json\" >> \"$RECORD\"\n",
    );
    let runner = fx.runner().await;
    let id = fx.filed(PARAMS).await;
    let runner = step(runner).await;
    fx.approve(id).await;
    let _runner = step(runner).await;
    assert_eq!(fx.status(id).await["result"], "ran");
    assert_eq!(
        fx.recipe_record(),
        format!(r#"journal:{{"job":"{id}","phase":"applying","result":null,"kind":"recipe"}}"#)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_reply_to_an_orphans_claim_does_not_block_the_recipe() {
    // Review finding S-F3. The runner restarts after the submit, so it has
    // no arguments for the approval; it claims it to fail it, and the
    // claim's answer is lost on the way back.
    let mut fx = Fx::new("orphanlost", true, true).await;
    let (b, url) = between(&fx.base, false).await;
    fx.cfg.daemon = url;
    let runner = fx.runner().await;
    let id = fx.filed(PARAMS).await;
    let runner = step(runner).await;
    fx.approve(id).await;
    drop(runner);
    let runner = fx.runner().await;
    b.drop_claim_reply.store(true, Ordering::SeqCst);
    let (runner, r) = try_step(runner).await;
    assert!(r.is_err(), "the lost reply is an error to back off on");
    assert_eq!(fx.status(id).await["state"], "claimed", "the claim arrived");
    assert_eq!(
        fx.recipe_journal().unfinished().unwrap(),
        Some(Unfinished::Claimed {
            job: id,
            kind: "recipe".into()
        })
    );
    // The next pass asks the daemon, finds the job claimed, and reports it
    // failed with nothing run. No restart is needed.
    let runner = step(runner).await;
    let st = fx.status(id).await;
    assert_eq!(st["result"], "recipe_failed", "{st}");
    assert_eq!(st["failure"]["category"], "plan_lost");
    assert_eq!(fx.recipe_journal().unfinished().unwrap(), None);
    assert_eq!(fx.recipe_record(), "", "nothing ran");
    // The recipe is not blocked: the next request runs.
    let id = fx.filed(PARAMS).await;
    let runner = step(runner).await;
    fx.approve(id).await;
    let _runner = step(runner).await;
    assert_eq!(fx.status(id).await["result"], "ran");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_job_whose_kind_does_not_fit_its_name_is_claimed_and_does_not_hold_the_loop() {
    // M4b review finding S-F2 and its recheck N1; backlog B8. Such an
    // approval was left unclaimed (M4b), and the daemon then handed it out
    // on every poll until it lapsed, so the runner served nothing else. It
    // is claimed and failed in one pass now, recorded by its kind from the
    // claim to the result.
    let mut fx = Fx::new("mislabeled", true, true).await;
    let (b, url) = between(&fx.base, false).await;
    fx.cfg.daemon = url;

    // A new job under the wrong kind is refused before anything runs.
    let runner = fx.runner().await;
    *b.poll_kind.lock().unwrap() = Some("trust");
    let id = fx.filed(PARAMS).await;
    let runner = step(runner).await;
    let st = fx.status(id).await;
    assert_eq!(st["result"], "refused", "{st}");
    assert_eq!(st["failure"]["category"], "unknown_project");
    *b.poll_kind.lock().unwrap() = None;

    // An approval, as it can happen with nobody lying: the daemon has the
    // project `web` on this runner, a trust of it is approved, and the
    // runner comes back with a configuration in which `web` is a recipe.
    let id = fx.trust().await;
    let runner = step(runner).await;
    fx.approve(id).await;
    drop(runner);
    let mut renamed = fx.cfg.clone();
    renamed.projects.clear();
    renamed
        .recipes
        .insert("web".to_string(), recipe_table(&fx.root, ""));
    let mut runner = blocking(move || {
        let mut r = Runner::new(renamed).unwrap();
        r.startup().unwrap();
        r
    })
    .await;
    runner = step(runner).await;
    let st = fx.status(id).await;
    assert_eq!(st["result"], "apply_failed", "ended at once: {st}");
    assert_eq!(st["failure"]["category"], "plan_lost", "{st}");
    // Recorded as what it is, a trust: in a project's journal, and closed.
    let by_kind = Journal::new(&ProjectPaths::new(&fx.cfg.state_dir, "web").unwrap());
    assert_eq!(by_kind.unfinished().unwrap(), None);
    assert!(fx.cfg.state_dir.join("projects/web/journal.json").is_file());
    assert!(
        !fx.cfg.state_dir.join("recipes/web").exists(),
        "none of it is in a recipe's state"
    );
    assert!(!fx.cfg.state_dir.join("projects/web/trusted").exists());
    drop(runner);

    // Then with the stand-in handing a job out under the wrong kind, as a
    // daemon under someone else's control could: an approved recipe, the
    // runner restarted, handed out as an apply.
    let runner = fx.runner().await;
    let id = fx.filed(PARAMS).await;
    let runner = step(runner).await;
    fx.approve(id).await;
    drop(runner);
    let runner = fx.runner().await;
    *b.poll_kind.lock().unwrap() = Some("apply");
    let runner = step(runner).await;
    // Claimed, so it is not handed out again. The daemon itself knows the
    // job as a recipe and does not take an apply's result for it, so there
    // it ends by its claim's lifetime; the runner is done with it.
    assert_eq!(fx.status(id).await["state"], "claimed");
    assert_eq!(fx.recipe_record(), "", "nothing ran");
    assert_eq!(fx.secret_calls(), "", "no secret was resolved");
    assert_eq!(fx.recipe_journal().unfinished().unwrap(), None);
    let by_kind = Journal::new(&ProjectPaths::new(&fx.cfg.state_dir, RECIPE).unwrap());
    assert_eq!(
        by_kind.unfinished().unwrap(),
        None,
        "closed where it was opened"
    );
    assert!(fx.recipe_jobs().is_empty());
    // The loop is not held: other work is served by the very next pass.
    *b.poll_kind.lock().unwrap() = None;
    let next = fx.trust().await;
    let runner = step(runner).await;
    assert_eq!(fx.status(next).await["state"], "waiting");
    fx.approve(next).await;
    drop(runner);

    // The other way round: that approved trust, the runner restarted,
    // handed out as a recipe.
    let runner = fx.runner().await;
    *b.poll_kind.lock().unwrap() = Some("recipe");
    let runner = step(runner).await;
    assert_eq!(fx.status(next).await["state"], "claimed");
    let as_recipe = ProjectPaths::for_recipe(&fx.cfg.state_dir, "web").unwrap();
    assert_eq!(recipe_job_ids(&as_recipe).unwrap().0, Vec::<u64>::new());
    assert!(
        !fx.cfg.state_dir.join("projects/web/trusted").exists(),
        "nothing was installed"
    );
    assert_eq!(fx.recipe_record(), "", "nothing ran");
    drop(runner);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stray_entry_among_the_recipe_journals_does_not_stop_the_runner() {
    // Review findings S-F4 and S-F6. A regular file where a recipe's state
    // directory would be: startup passes it over, and Terraform is served.
    let fx = Fx::new("stray", true, true).await;
    let recipes = fx.cfg.state_dir.join("recipes");
    std::fs::create_dir_all(&recipes).unwrap();
    std::fs::write(recipes.join("restore-marker"), b"not a directory").unwrap();
    std::fs::write(recipes.join(".hidden.tmp"), b"").unwrap();
    let runner = fx.runner().await;
    let runner = fx.trust_then_apply(runner).await;
    // A real recipe journal beside the stray entries is still recovered.
    drop(runner);
    fx.recipe_journal().claim(9_998, "recipe").unwrap();
    fx.recipe_journal().begin_recipe(9_998).unwrap();
    let _runner = fx.runner().await;
    assert_eq!(fx.recipe_journal().unfinished().unwrap(), None);
    assert!(recipes.join("restore-marker").is_file(), "left as it was");
}

// ---------------------------------------------------------------------
// The runner checks the approval itself (M5). In each test below the daemon
// says the job is approved; what differs is the approval it hands over.
// ---------------------------------------------------------------------

/// Job `id` ended `recipe_failed` as `approval_unverified`, with no detail,
/// and nothing was started for it: no command, no secret, no job directory.
async fn assert_unverified(fx: &Fx, id: u64) {
    let st = fx.status(id).await;
    assert_eq!(st["result"], "recipe_failed", "{st}");
    assert_eq!(st["failure"]["category"], "approval_unverified", "{st}");
    assert_eq!(st["failure"]["detail"], Value::Null, "{st}");
    assert_eq!(st["run"], Value::Null, "{st}");
    assert_eq!(fx.recipe_record(), "", "nothing ran");
    assert_eq!(fx.secret_calls(), "", "no secret was resolved");
    fx.assert_no_job_dirs();
}

/// The `nonce.json` of the one job of the recipe that has state now.
fn nonce_record(fx: &Fx) -> Value {
    serde_json::from_slice(&std::fs::read(fx.recipe_job().nonce_json()).unwrap()).unwrap()
}

/// The scope and nonce of the recipe job now waiting on the approver, as
/// the daemon shows them.
async fn waiting_scope(fx: &Fx) -> (shoephone::scope::RecipeScope, String) {
    let job = fx.get("/api/pending").await["job"].clone();
    let text = |name: &str| job["scope"][name].as_str().unwrap().to_owned();
    let scope = shoephone::scope::RecipeScope {
        recipe: text("recipe"),
        definition: text("definition"),
        args: text("args"),
        tree: None,
        runner_nonce: text("runner_nonce"),
    };
    (scope, job["nonce"].as_str().unwrap().to_owned())
}

/// An approval made here and not by the daemon's ceremony: `key` signs the
/// challenge for `scope` and `nonce` with `flags`, in the form the daemon
/// hands an approval to the runner.
fn crafted(
    key: &softkey::SoftKey,
    scope: &shoephone::scope::RecipeScope,
    nonce: &str,
    flags: u8,
) -> Value {
    let challenge = softkey::b64url(&softkey::sha256(&scope.bytes_to_sign(nonce).unwrap()));
    let signed = key.assert_as(&challenge, flags, "", &key.origin, 99);
    json!({
        "nonce": nonce,
        "credential_id": signed["id"],
        "authenticator_data": signed["response"]["authenticatorData"],
        "client_data_json": signed["response"]["clientDataJSON"],
        "signature": signed["response"]["signature"],
    })
}

/// A fixture whose runner talks to the daemon through a [`Between`], with a
/// recipe request submitted and waiting on the approver.
async fn waiting_behind_a_stand_in(name: &str) -> (Fx, Between, Runner, u64) {
    let mut fx = Fx::new(name, true, true).await;
    let (b, url) = between(&fx.base, false).await;
    fx.cfg.daemon = url;
    let runner = fx.runner().await;
    let id = fx.filed(PARAMS).await;
    let runner = step(runner).await;
    assert_eq!(fx.status(id).await["state"], "waiting");
    (fx, b, runner, id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_claim_carries_the_approval_for_a_recipe_and_nothing_new_for_terraform() {
    let (fx, b, runner, id) = waiting_behind_a_stand_in("claimshape").await;
    // The runner nonce is on disk, for this job, before anyone is asked.
    let (scope, nonce) = waiting_scope(&fx).await;
    assert_eq!(
        nonce_record(&fx),
        json!({"job": id.to_string(), "runner_nonce": scope.runner_nonce, "used": false})
    );
    fx.approve(id).await;
    let runner = step(runner).await;
    assert_eq!(fx.status(id).await["result"], "ran");
    // That it was spent before the run is shown by the test in which the
    // command reads the record. Once the job is over its record is gone, so
    // nothing can spend that nonce again.
    assert!(fx.recipe_jobs().is_empty(), "the record goes with the job");

    let claim = b.claims.lock().unwrap()[0].clone();
    assert_eq!(claim["kind"], "recipe");
    assert_eq!(claim["runner_nonce"], json!(scope.runner_nonce));
    let approval = claim["approval"].as_object().expect("an approval");
    let mut members: Vec<&str> = approval.keys().map(String::as_str).collect();
    members.sort_unstable();
    assert_eq!(
        members,
        [
            "authenticator_data",
            "client_data_json",
            "credential_id",
            "nonce",
            "signature"
        ],
        "the assertion and the nonce, nothing else"
    );
    assert_eq!(approval["nonce"], json!(nonce));
    assert_eq!(
        approval["credential_id"],
        json!(softkey::b64url(&fx.device.lock().unwrap().key.cred_id))
    );
    // Rollout rule 3: a runner from before the approval reads a claim's
    // answer as a scope alone. It still can.
    let older: shoephone::api::JobScopeWire = serde_json::from_value(claim.clone()).unwrap();
    assert!(matches!(older, shoephone::api::JobScopeWire::Recipe(_)));

    // A trust's and an apply's claim are what they were: the scope's own
    // members and no other.
    let _runner = fx.trust_then_apply(runner).await;
    let claims = b.claims.lock().unwrap().clone();
    assert_eq!(claims.len(), 3);
    for (claim, kind) in claims[1..].iter().zip(["trust", "apply"]) {
        assert_eq!(claim["kind"], kind);
        assert!(claim.get("approval").is_none(), "{claim}");
        let scope: shoephone::api::JobScopeWire = serde_json::from_value(claim.clone()).unwrap();
        assert_eq!(serde_json::to_value(&scope).unwrap(), *claim);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_job_the_daemon_marks_approved_with_no_signature_runs_nothing() {
    // The daemon's approval forged: the job is approved, by the test hook,
    // and no device signed anything.
    let fx = Fx::new("forged", true, true).await;
    let runner = fx.runner().await;
    let id = fx.filed(PARAMS).await;
    let runner = step(runner).await;
    fx.approve_by_hook(id).await;
    assert_eq!(fx.status(id).await["state"], "approved");
    let runner = step(runner).await;
    assert_unverified(&fx, id).await;
    assert!(
        fx.recipe_jobs().is_empty(),
        "the job's nonce record went with it, never spent"
    );
    assert_eq!(
        fx.ledger_kinds(id).await,
        [
            "recipe_requested",
            "recipe_started",
            "recipe_waiting",
            "job_approved",
            "recipe_failed"
        ]
    );
    // The recipe is not blocked: a request a device approves runs.
    let id = fx.filed(PARAMS).await;
    let runner = step(runner).await;
    fx.approve(id).await;
    let _runner = step(runner).await;
    assert_eq!(fx.status(id).await["result"], "ran");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_daemon_that_forwards_no_approval_gets_every_recipe_refused_and_terraform_works() {
    // Rollout rule 3: this runner beside a daemon from before approvals
    // were forwarded. The device does approve; the claim's answer is the
    // scope alone, as that daemon sends it.
    let (fx, b, mut runner, mut id) = waiting_behind_a_stand_in("noforward").await;
    *b.claim_approval.lock().unwrap() = Some(Value::Null);
    for round in 0..2 {
        if round > 0 {
            id = fx.filed(PARAMS).await;
            runner = step(runner).await;
        }
        fx.approve(id).await;
        runner = step(runner).await;
        assert_unverified(&fx, id).await;
    }
    let _runner = fx.trust_then_apply(runner).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_signed_by_an_unlisted_key_runs_nothing() {
    // The device enrolled with the daemon is not the one the runner lists.
    let mut fx = Fx::new("unlisted", true, true).await;
    let stranger = softkey::SoftKey::new("localhost", "http://localhost");
    fx.cfg.approvers = [("phone".to_string(), listed(&stranger))].into();
    let (b, url) = between(&fx.base, false).await;
    fx.cfg.daemon = url;
    let runner = fx.runner().await;
    let id = fx.filed(PARAMS).await;
    let runner = step(runner).await;
    fx.approve(id).await;
    let runner = step(runner).await;
    assert_unverified(&fx, id).await;

    // And a key the runner does not list, signing under the credential id
    // of the one it does.
    let id = fx.filed(PARAMS).await;
    let runner = step(runner).await;
    let (scope, nonce) = waiting_scope(&fx).await;
    let mut forged = crafted(&fx.device.lock().unwrap().key, &scope, &nonce, 0x05);
    forged["credential_id"] = json!(softkey::b64url(&stranger.cred_id));
    *b.claim_approval.lock().unwrap() = Some(forged);
    fx.approve(id).await;
    let _runner = step(runner).await;
    assert_unverified(&fx, id).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_of_a_different_scope_runs_nothing() {
    // The listed device signs, with this job's runner nonce and the
    // daemon's nonce, a scope with other arguments: what the approver
    // would have signed had the daemon shown them something else.
    let (fx, b, runner, id) = waiting_behind_a_stand_in("otherscope").await;
    let (mut scope, nonce) = waiting_scope(&fx).await;
    scope.args = "f".repeat(64);
    let other = crafted(&fx.device.lock().unwrap().key, &scope, &nonce, 0x05);
    *b.claim_approval.lock().unwrap() = Some(other);
    fx.approve(id).await;
    let _runner = step(runner).await;
    assert_unverified(&fx, id).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_for_a_different_relying_party_runs_nothing() {
    let (fx, b, runner, id) = waiting_behind_a_stand_in("otherrp").await;
    let (scope, nonce) = waiting_scope(&fx).await;
    let elsewhere = {
        let mut device = fx.device.lock().unwrap();
        device.key.rp_id = "elsewhere.example.internal".into();
        let made = crafted(&device.key, &scope, &nonce, 0x05);
        device.key.rp_id = "localhost".into();
        made
    };
    *b.claim_approval.lock().unwrap() = Some(elsewhere);
    fx.approve(id).await;
    let _runner = step(runner).await;
    assert_unverified(&fx, id).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_without_user_presence_runs_nothing() {
    let (fx, b, runner, id) = waiting_behind_a_stand_in("notpresent").await;
    let (scope, nonce) = waiting_scope(&fx).await;
    // User verified, user not present.
    let absent = crafted(&fx.device.lock().unwrap().key, &scope, &nonce, 0x04);
    *b.claim_approval.lock().unwrap() = Some(absent);
    fx.approve(id).await;
    let _runner = step(runner).await;
    assert_unverified(&fx, id).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_replayed_for_a_second_job_runs_nothing() {
    let (fx, b, runner, first) = waiting_behind_a_stand_in("replayed").await;
    fx.approve(first).await;
    let runner = step(runner).await;
    assert_eq!(fx.status(first).await["result"], "ran");
    let used = b.claims.lock().unwrap()[0]["approval"].clone();
    assert!(used.is_object());

    // The same request again. The device approves it too, so the daemon's
    // own state is in order; the runner is handed the first job's approval.
    let second = fx.filed(PARAMS).await;
    let runner = step(runner).await;
    *b.claim_approval.lock().unwrap() = Some(used);
    fx.approve(second).await;
    let _runner = step(runner).await;
    let st = fx.status(second).await;
    assert_eq!(st["result"], "recipe_failed", "{st}");
    assert_eq!(st["failure"]["category"], "approval_unverified", "{st}");
    assert_eq!(
        fx.recipe_record().matches("call\n").count(),
        1,
        "only the first job's command ran"
    );
    assert!(
        fx.recipe_jobs().is_empty(),
        "the second job's record went with it; nothing is left to spend"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_runner_nonce_already_spent_is_not_accepted_again() {
    // A good approval of this very job, and the record says its nonce was
    // used before: the approval is not acted on a second time.
    let fx = Fx::new("spent", true, true).await;
    let runner = fx.runner().await;
    let id = fx.filed(PARAMS).await;
    let runner = step(runner).await;
    let mut record = nonce_record(&fx);
    record["used"] = json!(true);
    std::fs::write(fx.recipe_job().nonce_json(), record.to_string()).unwrap();
    fx.approve(id).await;
    let runner = step(runner).await;
    assert_unverified(&fx, id).await;

    // So is one whose record names another job.
    let id = fx.filed(PARAMS).await;
    let runner = step(runner).await;
    let mut record = nonce_record(&fx);
    record["job"] = json!((id + 100).to_string());
    std::fs::write(fx.recipe_job().nonce_json(), record.to_string()).unwrap();
    fx.approve(id).await;
    let _runner = step(runner).await;
    assert_unverified(&fx, id).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_recipes_and_no_approver_keys_every_recipe_is_refused_and_terraform_works() {
    // Rollout rule 1: a runner that has recipes and lists no device, as one
    // upgraded from before approvals were checked. It fails closed, and
    // before anyone is asked.
    let mut fx = Fx::new("nokeys", true, true).await;
    fx.cfg.approval = None;
    fx.cfg.approvers = BTreeMap::new();
    let mut runner = fx.runner().await;
    assert_eq!(fx.listed().await, [RECIPE]);
    for _ in 0..2 {
        let id = fx.filed(PARAMS).await;
        runner = step(runner).await;
        let st = fx.status(id).await;
        assert_eq!(st["result"], "plan_failed", "{st}");
        assert_eq!(st["failure"]["category"], "no_approver_keys", "{st}");
        assert_eq!(
            fx.get("/api/pending").await["job"],
            Value::Null,
            "the approver was never asked"
        );
    }
    assert_eq!(fx.recipe_record(), "", "nothing ran");
    assert_eq!(fx.secret_calls(), "", "no secret was resolved");
    assert!(fx.recipe_jobs().is_empty(), "no nonce was drawn");
    // A trust and an apply need no approver key.
    let _runner = fx.trust_then_apply(runner).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_exported_keys_are_what_the_runner_takes_and_hold_nothing_else() {
    let mut fx = Fx::new("export", true, true).await;
    // `shoephoned devices --export-keys`, run as the operator runs it at
    // the daemon's console, against the daemon's own state directory.
    let daemon_dir = fx.root.join("daemon");
    let config = fx.root.join("shoephoned.toml");
    std::fs::write(
        &config,
        format!(
            "state_dir = {:?}\nca_key = {:?}\nrp_id = \"localhost\"\n\
             rp_origin = \"http://localhost\"\n[principals]\nweb01 = \"agent-admin:web01\"\n",
            daemon_dir.display().to_string(),
            daemon_dir.join("user_ca").display().to_string()
        ),
    )
    .unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_shoephoned"))
        .env("SHOEPHONED_ALLOW_TEST_HOOKS", "1")
        .args([
            "--config",
            config.to_str().unwrap(),
            "devices",
            "--export-keys",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(out.stderr.is_empty(), "{out:?}");
    let text = String::from_utf8(out.stdout).unwrap();

    // Exactly one table of two members, the ones the fixture computes from
    // the key itself. A member the runner does not know would fail to
    // parse; a line outside the table would too.
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Exported {
        approvers: BTreeMap<String, ApproverConfig>,
    }
    let exported: Exported = toml::from_str(&text).unwrap();
    let want = listed(&fx.device.lock().unwrap().key);
    assert_eq!(exported.approvers.len(), 1);
    let (handle, got) = exported.approvers.iter().next().unwrap();
    assert_eq!(handle.len(), 8, "the device's handle: {handle}");
    assert_eq!(
        (&got.credential_id, &got.public_key),
        (&want.credential_id, &want.public_key)
    );
    assert_eq!(
        text,
        format!(
            "[approvers.{handle}]\ncredential_id = \"{}\"\npublic_key = \"{}\"\n",
            want.credential_id, want.public_key
        ),
        "nothing but the keys: no device name, no push data, no counter"
    );
    assert!(!text.contains("test-phone"));

    // A runner configured from that text accepts the device's approval.
    fx.cfg.approvers = exported.approvers;
    let runner = fx.runner().await;
    let id = fx.filed(PARAMS).await;
    let runner = step(runner).await;
    fx.approve(id).await;
    let _runner = step(runner).await;
    assert_eq!(fx.status(id).await["result"], "ran");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_apply_claim_that_hands_back_another_scope_applies_nothing() {
    // Rollout rule 5: the claim's answer changed type under the Terraform
    // path, and the comparison of its scope with the submitted one is the
    // statement that changed. A trust and an apply through the stand-in
    // show it still passes what it passed; this shows it still refuses.
    let mut fx = Fx::new("applyswap", true, true).await;
    let (b, url) = between(&fx.base, false).await;
    fx.cfg.daemon = url;
    let runner = fx.runner().await;
    let runner = fx.trust_then_apply(runner).await;
    let applies = |fx: &Fx| {
        std::fs::read_to_string(fx.root.join("record"))
            .unwrap()
            .matches("arg:apply")
            .count()
    };
    assert_eq!(applies(&fx), 1);

    let body = ApplyBody {
        project: "web".into(),
        manifest: r#"{"region":"east"}"#.into(),
        allow_destroy: false,
        reason: "runner recipe test: an apply whose claim is changed".into(),
        requester: "test".into(),
        context: None,
    };
    let c = fx.client.clone();
    let id = blocking(move || c.apply(&body)).await.unwrap().id;
    let runner = step(runner).await;
    assert_eq!(fx.status(id).await["state"], "waiting");
    fx.approve(id).await;
    *b.claim_member.lock().unwrap() = Some(("plan", json!("f".repeat(64))));
    let _runner = step(runner).await;
    let st = fx.status(id).await;
    assert_eq!(st["result"], "apply_failed", "{st}");
    assert_eq!(st["failure"]["category"], "scope_mismatch", "{st}");
    assert_eq!(applies(&fx), 1, "the second apply did not run");
}

// ---------------------------------------------------------------------
// From the M5 review.
// ---------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_made_here_with_nothing_changed_runs() {
    // Review finding T-F1, the control for the four tests that hand the
    // runner an approval built by `crafted` with one thing wrong: built
    // with nothing wrong, it is accepted. So each of those tests is refused
    // for the one thing it changed.
    let (fx, b, runner, id) = waiting_behind_a_stand_in("control").await;
    let (scope, nonce) = waiting_scope(&fx).await;
    let good = crafted(&fx.device.lock().unwrap().key, &scope, &nonce, 0x05);
    *b.claim_approval.lock().unwrap() = Some(good.clone());
    fx.approve(id).await;
    let _runner = step(runner).await;
    let st = fx.status(id).await;
    assert_eq!(st["result"], "ran", "{st}");
    assert_ne!(
        b.claims.lock().unwrap()[0]["approval"],
        good,
        "the runner was handed the one made here, not the daemon's"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_nonce_is_marked_used_on_disk_before_the_command_starts() {
    // Review finding T-F2. The command reads the nonce record while it
    // runs: it must already say the nonce was used, so that the same
    // approval could not start a second command even while this one runs.
    let mut fx = Fx::new("spendorder", true, true).await;
    // The job's record is in a directory named for the job, as the job
    // directory the command runs in is.
    let jobs = fx.cfg.state_dir.join("recipes").join(RECIPE).join("jobs");
    fx.cfg.recipes.insert(
        RECIPE.to_string(),
        recipe_table(
            &fx.root,
            &format!("JOBS = {{ value = {:?} }}\n", jobs.display().to_string()),
        ),
    );
    write_tool(
        &fx.root,
        "#!/bin/sh\nprintf 'nonce:' >> \"$RECORD\"\n\
         /bin/cat \"$JOBS/${PWD##*/}/nonce.json\" >> \"$RECORD\"\n",
    );
    let runner = fx.runner().await;
    let id = fx.filed(PARAMS).await;
    let runner = step(runner).await;
    let before = nonce_record(&fx);
    assert_eq!(before["used"], false, "not used while the request waits");
    fx.approve(id).await;
    let _runner = step(runner).await;
    assert_eq!(fx.status(id).await["result"], "ran");
    assert_eq!(
        fx.recipe_record(),
        format!(
            r#"nonce:{{"job":"{id}","runner_nonce":{},"used":true}}"#,
            before["runner_nonce"]
        )
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approval_that_arrives_after_the_runners_own_limit_runs_nothing() {
    // Review findings S-F1 and X-F2, and the check of their fix. The daemon
    // decides when the runner hears of an approval; a real one held back
    // past the runner's limit (15 minutes here, measured by the runner from
    // its submit) is refused. The age is read from two clocks, because the
    // monotonic one may stand still while the machine is suspended, and
    // either saying "too old" is enough. The test hook adds to a pending
    // job's age on either clock; it cannot take any away.
    use shoephone::runner::run::TestClocks;
    use std::time::Duration;
    let minutes = |m: u64| Duration::from_secs(m * 60);
    let fx = Fx::new("held", true, true).await;
    let mut runner = fx.runner().await;

    // Inside the limit on both clocks: one minute to spare.
    let id = fx.filed(PARAMS).await;
    runner = step(runner).await;
    fx.approve(id).await;
    runner.test_hooks_clocks(TestClocks {
        monotonic: minutes(14),
        wall: minutes(14),
        wall_back: Duration::ZERO,
    });
    runner = step(runner).await;
    let st = fx.status(id).await;
    assert_eq!(st["result"], "ran", "{st}");
    assert_eq!(fx.recipe_record().matches("call\n").count(), 1);

    // The same device and a real approval each time, refused when: the
    // monotonic clock says a minute late; the wall clock does while the
    // monotonic one stood still (the machine was suspended); the wall
    // clock went backwards, so the age cannot be known.
    for (what, clocks) in [
        (
            "late by the monotonic clock",
            TestClocks {
                monotonic: minutes(16),
                ..TestClocks::default()
            },
        ),
        (
            "late by the wall clock only",
            TestClocks {
                wall: minutes(16),
                ..TestClocks::default()
            },
        ),
        (
            "the wall clock went backwards",
            TestClocks {
                wall_back: minutes(60),
                ..TestClocks::default()
            },
        ),
    ] {
        runner.test_hooks_clocks(TestClocks::default());
        let id = fx.filed(PARAMS).await;
        runner = step(runner).await;
        fx.approve(id).await;
        runner.test_hooks_clocks(clocks);
        runner = step(runner).await;
        let st = fx.status(id).await;
        assert_eq!(st["result"], "recipe_failed", "{what}: {st}");
        assert_eq!(
            st["failure"]["category"], "approval_unverified",
            "{what}: {st}"
        );
        assert_eq!(
            fx.recipe_record().matches("call\n").count(),
            1,
            "{what}: only the first job's command ran"
        );
        assert!(
            fx.recipe_jobs().is_empty(),
            "{what}: the record went with the job, unspent"
        );
        fx.assert_no_job_dirs();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_nonce_record_that_cannot_be_read_runs_nothing_and_is_not_called_a_replay() {
    // Review finding S-F2. A good approval, and the runner's own record is
    // damaged: nothing runs, and the failure is the runner's storage, not
    // an approval that failed its check.
    let fx = Fx::new("recordio", true, true).await;
    let runner = fx.runner().await;
    let id = fx.filed(PARAMS).await;
    let runner = step(runner).await;
    std::fs::write(fx.recipe_job().nonce_json(), b"{").unwrap();
    fx.approve(id).await;
    let _runner = step(runner).await;
    let st = fx.status(id).await;
    assert_eq!(st["result"], "recipe_failed", "{st}");
    assert_eq!(st["failure"]["category"], "journal_unavailable", "{st}");
    assert_eq!(st["run"], Value::Null, "{st}");
    assert_eq!(fx.recipe_record(), "", "nothing ran");
    assert_eq!(fx.secret_calls(), "", "no secret was resolved");
    fx.assert_no_job_dirs();
}
