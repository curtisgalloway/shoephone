// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! Recipes that run from a source tree, end to end through the real runner
//! loop: the real daemon (with test hooks), the runner in-process with no
//! sandbox, real git, a repository made here as the remote, and approvals
//! by a software authenticator through the daemon's real ceremony.
//!
//! The remote is a directory in this test's own scratch space; nothing is
//! fetched from anywhere else. What needs root (git run as the review
//! user, the tree owned by root with the recipe's user's group) and what
//! needs the sandbox (the tree mounted read-only) is not run here.

mod common;

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use shoephone::ca::UserCaFiles as _;
use shoephone::runner::approval::public_key_text;
use shoephone::runner::config::{ApprovalConfig, ApproverConfig, RecipeConfig, RunnerConfig};
use shoephone::runner::exec;
use shoephone::runner::run::Runner;

use common::*;

const RECIPE: &str = "deploy-site";
const PLAIN: &str = "rotate-logs";

/// The recipe's program. It records where it ran, what the tree's page
/// holds, every entry in its working directory, the secret it was given
/// and its arguments, writes a file into the directory that is its own,
/// and then runs the tree's build script, which only an executable file in
/// the working directory can satisfy. While a file `<record>.hold` exists
/// it waits after its first line, so a test can keep one job running.
/// Shell built-ins only: a recipe's environment has no `PATH`.
const TOOL: &str = "#!/bin/sh\n\
printf 'call\\n' >> \"$RECORD\"\n\
while [ -e \"$RECORD.hold\" ]; do :; done\n\
printf 'pwd:%s\\n' \"$PWD\" >> \"$RECORD\"\n\
if [ -f page ]; then IFS= read -r line < page; printf 'page:%s\\n' \"$line\" >> \"$RECORD\"; fi\n\
for f in * .[!.]*; do [ -e \"$f\" ] && printf 'entry:%s\\n' \"$f\" >> \"$RECORD\"; done\n\
printf 'token:%s\\n' \"$SITE_TOKEN\" >> \"$RECORD\"\n\
for a in \"$@\"; do printf 'arg:%s\\n' \"$a\" >> \"$RECORD\"; done\n\
if [ -d ../work ]; then printf 'out\\n' > ../work/output && printf 'wrote:work\\n' >> \"$RECORD\"; fi\n\
if [ -f build.sh ]; then ./build.sh || exit 7; fi\n";

/// The tree's build script: it can be run only if the export kept it
/// executable, and what it records is its own revision's text.
fn build_script(revision: &str) -> String {
    format!("#!/bin/sh\nprintf 'built:{revision}\\n' >> \"$RECORD\"\n")
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into()
}

/// git as the remote's author uses it, with no configuration from the
/// machine the tests run on.
fn g(dir: &Path, args: &[&str]) -> String {
    // By its absolute path: with a bare name and a cleared environment the
    // standard library forks to search the child's `PATH`, and a fork in a
    // test binary with many threads is what killed a child now and then on
    // macOS before (see `settle_before_fork`).
    let out = Command::new("/usr/bin/git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "user.name=Test Author",
            "-c",
            "user.email=author@example.invalid",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

struct Fx {
    /// This fixture's own directory, with a name nothing else can guess,
    /// removed when the fixture is dropped.
    _tmp: tempfile::TempDir,
    root: PathBuf,
    base: String,
    cfg: RunnerConfig,
    /// The remote: a repository with a work tree, on branch `main`.
    remote: PathBuf,
    device: Arc<Mutex<softkey::Enrolled>>,
    _daemon: Running,
}

fn write_executable(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// A `[recipes.<name>]` table whose program is the fixture's tool.
/// `source` is the lines of its `[source]` table, or empty for a recipe
/// with no source.
fn recipe_table(root: &Path, source: &str) -> RecipeConfig {
    let text = format!(
        "description = \"Build and publish the example site\"\n\
         program = {program:?}\n\
         args = [\"--target\", \"{{target}}\"]\n\
         user = \"recipe-site\"\n\
         timeout_minutes = 2\n\
         [params]\n\
         target = {{ type = \"string\", one_of = [\"staging\", \"production\"] }}\n\
         [env]\n\
         SITE_TOKEN = {{ secret = \"site-publish-token\" }}\n\
         RECORD = {{ value = {record:?} }}\n\
         {source}",
        program = root.join("tool").display().to_string(),
        record = root.join("recipe-record").display().to_string(),
    );
    toml::from_str(&text).unwrap()
}

fn source_table(remote: &Path, branch: &str) -> String {
    format!(
        "[source]\nremote = {:?}\nbranch = {branch:?}\n",
        remote.display().to_string()
    )
}

impl Fx {
    /// A daemon, a remote with one commit, and a runner configuration with
    /// the recipe `deploy-site` whose source is that remote's `main`, and
    /// the recipe `rotate-logs`, which has no source.
    async fn new(name: &str) -> Fx {
        Fx::with(name, false).await
    }

    /// [`Fx::new`], with the daemon told whether runs of `deploy-site` may
    /// overlap.
    async fn with(name: &str, parallel: bool) -> Fx {
        let tmp = tempfile::Builder::new()
            .prefix(&format!("shoephone-source-{name}-"))
            .tempdir()
            .unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let key = runner_key();
        let daemon_dir = root.join("daemon");
        std::fs::create_dir_all(&daemon_dir).unwrap();
        let ca_key = daemon_dir.join("user_ca");
        shoephone::ca::UserCa::generate("test CA")
            .unwrap()
            .write_openssh_file(&ca_key)
            .unwrap();
        let mut config = test_config(&daemon_dir, &ca_key, None, &[], &[("r1", &key)]);
        for recipe in [RECIPE, PLAIN] {
            config.recipes.insert(
                recipe.to_owned(),
                shoephone::config::RecipeConfig {
                    runner: "r1".into(),
                    parallel: parallel && recipe == RECIPE,
                },
            );
        }
        let (client, daemon) = start_config(config).await;
        let (dir, base) = (daemon_dir.clone(), client.base().to_owned());
        let device = blocking(move || softkey::enroll(&dir, &base, "test-phone")).await;
        let approver = {
            use ring::signature::KeyPair;
            let point = device.key.key.public_key().as_ref();
            ApproverConfig {
                credential_id: softkey::b64url(&device.key.cred_id),
                public_key: public_key_text(&point[1..33], &point[33..65]).unwrap(),
            }
        };
        let key_file = root.join("runner.key");
        key.write_openssh_file(&key_file, ssh_key::LineEnding::LF)
            .unwrap();
        write_executable(&root.join("tool"), TOOL);
        std::fs::write(
            root.join("secret.sh"),
            format!(
                "printf '%s\\n' \"$1\" >> '{}'\nprintf 'value-of-%s\\n' \"$1\"\n",
                root.join("secret-calls").display()
            ),
        )
        .unwrap();
        let remote = root.join("remote");
        std::fs::create_dir_all(&remote).unwrap();
        g(&remote, &["init", "--quiet", "-b", "main"]);
        let mut recipes = BTreeMap::new();
        recipes.insert(
            RECIPE.to_string(),
            recipe_table(&root, &source_table(&remote, "main")),
        );
        recipes.insert(PLAIN.to_string(), recipe_table(&root, ""));
        let cfg = RunnerConfig {
            name: "r1".into(),
            daemon: client.base().to_owned(),
            key: key_file,
            state_dir: root.join("state"),
            log_dir: root.join("logs"),
            log_days: 30,
            terraform: "/usr/bin/false".into(),
            plugin_dir: root.join("plugins"),
            bwrap: "/usr/bin/bwrap".into(),
            git: "/usr/bin/git".into(),
            review_user: "shoephone-review".into(),
            terraform_user: "shoephone-terraform".into(),
            secret_command: vec![
                "/bin/sh".into(),
                root.join("secret.sh").display().to_string(),
            ],
            secret_env: Vec::new(),
            terraform_timeout_minutes: 1,
            max_running_recipes: 4,
            poll_seconds: 2,
            projects: BTreeMap::new(),
            recipes,
            approval: Some(ApprovalConfig {
                rp_id: "localhost".into(),
                origins: vec!["http://localhost".into()],
                allow_synced_credentials: false,
                max_age_minutes: 15,
                terraform: Default::default(),
            }),
            approvers: [("phone".to_string(), approver)].into(),
        };
        exec::test_hooks_run_without_sandbox();
        let fx = Fx {
            _tmp: tmp,
            root,
            base: client.base().to_owned(),
            cfg,
            remote,
            device: Arc::new(Mutex::new(device)),
            _daemon: daemon,
        };
        fx.push("one", "Publish the first page");
        fx
    }

    /// Commits a new revision of the site to the remote's `main`: a page
    /// and a build script that both say `revision`. Returns the commit id.
    fn push(&self, revision: &str, subject: &str) -> String {
        std::fs::write(self.remote.join("page"), format!("{revision}\n")).unwrap();
        write_executable(&self.remote.join("build.sh"), &build_script(revision));
        std::fs::create_dir_all(self.remote.join("site")).unwrap();
        std::fs::write(self.remote.join("site/index.html"), revision).unwrap();
        g(&self.remote, &["add", "-A"]);
        g(&self.remote, &["commit", "--quiet", "-m", subject]);
        g(&self.remote, &["rev-parse", "HEAD"])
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

    /// File a request for `recipe` with `target`; returns its id.
    async fn filed_for(&self, recipe: &str, target: &str) -> u64 {
        let url = format!("{}/api/run", self.base);
        let body = json!({
            "recipe": recipe,
            "params": format!("target={target}\n"),
            "reason": "source tree test: publish the site",
            "requester": "test",
        });
        blocking(move || {
            let resp = agent().post(&url).send_json(body).unwrap();
            let http = resp.status().as_u16();
            let v = resp.into_body().read_json::<Value>().unwrap();
            assert_eq!(http, 200, "{v}");
            v["id"].as_u64().unwrap()
        })
        .await
    }

    async fn filed(&self, recipe: &str) -> u64 {
        self.filed_for(recipe, "staging").await
    }

    async fn status(&self, id: u64) -> Value {
        self.get(&format!("/api/job/{id}")).await
    }

    async fn pending(&self) -> Value {
        self.get("/api/pending").await["job"].clone()
    }

    async fn approve(&self, id: u64) {
        let (device, base) = (self.device.clone(), self.base.clone());
        blocking(move || device.lock().unwrap().approve(&base, id)).await;
    }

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

    fn record(&self) -> String {
        std::fs::read_to_string(self.root.join("recipe-record")).unwrap_or_default()
    }

    fn secret_calls(&self) -> String {
        std::fs::read_to_string(self.root.join("secret-calls")).unwrap_or_default()
    }

    fn job_dir(&self, id: u64) -> PathBuf {
        self.cfg.state_dir.join("jobs").join(id.to_string())
    }

    fn git_runs(&self) -> usize {
        exec::test_hooks_git_runs(&self.cfg.state_dir)
    }

    /// The entries of the state directory, sorted.
    fn state_entries(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.cfg.state_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    fn assert_no_job_dirs(&self) {
        let left: Vec<_> = std::fs::read_dir(self.cfg.state_dir.join("jobs"))
            .map(|d| d.filter_map(|e| e.ok()).map(|e| e.path()).collect())
            .unwrap_or_default();
        assert!(left.is_empty(), "job directories left: {left:?}");
    }
}

fn mode(p: &Path) -> u32 {
    std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777
}

/// One pass of the loop, and then the end of whatever recipe it started.
async fn step(mut runner: Runner) -> Runner {
    blocking(move || {
        runner.step().unwrap();
        runner.test_hooks_settle().unwrap();
        runner
    })
    .await
}

/// The recipe display as a daemon from before source trees declares it: the
/// three fields it had, and serde's default of ignoring what it does not
/// know. A stand-in for that daemon's own type, copied from the revision
/// before this milestone.
#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
struct OlderRecipeDisplay {
    #[serde(default)]
    description: String,
    args: Vec<String>,
    #[serde(default)]
    secrets: Vec<String>,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_command_runs_in_exactly_the_approved_commits_tree() {
    let fx = Fx::new("exact").await;
    let head = g(&fx.remote, &["rev-parse", "HEAD"]);
    let runner = fx.runner().await;
    assert_eq!(fx.git_runs(), 0, "nothing is fetched before a request");
    let id = fx.filed(RECIPE).await;
    let runner = step(runner).await;
    let st = fx.status(id).await;
    assert_eq!(st["state"], "waiting", "{st}");
    assert!(fx.git_runs() > 0, "the fetch ran at the submit");
    assert_eq!(fx.record(), "", "nothing runs before the approval");
    assert_eq!(fx.secret_calls(), "", "no secret before the claim");

    // What the approver signs: the digest of the tree in the job directory.
    // What the approver is shown beside it: the commit and its subject.
    let job = fx.pending().await;
    assert_eq!(job["id"], json!(id));
    let tree = job["scope"]["tree"].as_str().unwrap().to_owned();
    assert_eq!(tree.len(), 64);
    assert_eq!(exec::source_tree_digest(&fx.job_dir(id)).unwrap(), tree);
    let shown = &job["display"]["recipe"];
    assert_eq!(shown["source"]["commit"], json!(head));
    assert_eq!(shown["source"]["subject"], "Publish the first page");
    assert_eq!(shown["args"], json!(["--target", "staging"]));
    // While the request waits: the job directory holds the tree and the
    // command's own empty directory, and nothing of the fetch. The tree
    // holds the commit's files and nothing of git's, and none of it is
    // writable by anyone but its owner (root, in a deployed runner).
    let job_dir = fx.job_dir(id);
    let mut held: Vec<String> = std::fs::read_dir(&job_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    held.sort();
    assert_eq!(held, ["tree", "work"]);
    let tree_dir = job_dir.join("tree");
    assert_eq!(std::fs::read(tree_dir.join("page")).unwrap(), b"one\n");
    assert!(!tree_dir.join(".git").exists());
    assert_eq!(mode(&job_dir), 0o711);
    assert_eq!(mode(&tree_dir), 0o750);
    assert_eq!(mode(&tree_dir.join("page")), 0o640);
    assert_eq!(mode(&tree_dir.join("build.sh")), 0o750);
    assert_eq!(mode(&job_dir.join("work")), 0o700);
    assert_eq!(std::fs::read_dir(job_dir.join("work")).unwrap().count(), 0);

    // Rollout rule 3, one mix: a daemon from before source trees reads the
    // same display, ignores the commit and keeps the rest.
    let older: OlderRecipeDisplay = serde_json::from_value(shown.clone()).unwrap();
    assert_eq!(older.args, ["--target", "staging"]);
    assert_eq!(older.secrets, ["site-publish-token"]);
    assert_eq!(older.description, "Build and publish the example site");

    fx.approve(id).await;
    let _runner = step(runner).await;
    let st = fx.status(id).await;
    assert_eq!(st["result"], "ran", "{st}");
    // The command ran once, in the tree, with the approved arguments and
    // the secret; its working directory held the commit's files and nothing
    // else; it could write in the directory that is its own; and the
    // tree's own script ran as an executable.
    assert_eq!(
        fx.record(),
        format!(
            "call\npwd:{}\npage:one\nentry:build.sh\nentry:page\nentry:site\n\
             token:value-of-site-publish-token\narg:--target\narg:staging\nwrote:work\n\
             built:one\n",
            tree_dir.display()
        )
    );
    assert_eq!(fx.secret_calls(), "site-publish-token\n");
    // Nothing of the commit is in the job status or the ledger.
    let ledger = fx.get("/api/ledger?limit=500").await.to_string();
    for text in [st.to_string(), ledger] {
        for absent in [head.as_str(), "Publish the first page", tree.as_str()] {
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
    // Rollout rule 4: nothing of a source is kept on disk. The tree went
    // with the job directory, and the state directory has no entry it did
    // not have before source trees.
    fx.assert_no_job_dirs();
    assert_eq!(fx.state_entries(), ["jobs", "recipes"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_commit_added_to_the_branch_after_the_request_does_not_change_what_runs() {
    let fx = Fx::new("moves").await;
    let first = g(&fx.remote, &["rev-parse", "HEAD"]);
    let runner = fx.runner().await;
    let id = fx.filed(RECIPE).await;
    let runner = step(runner).await;
    let job = fx.pending().await;
    let signed_tree = job["scope"]["tree"].as_str().unwrap().to_owned();
    assert_eq!(job["display"]["recipe"]["source"]["commit"], json!(first));

    // The branch moves while the request waits for its approval.
    let second = fx.push("two", "Publish the second page");
    assert_ne!(first, second);
    let fetches = fx.git_runs();
    fx.approve(id).await;
    let runner = step(runner).await;
    let st = fx.status(id).await;
    assert_eq!(st["result"], "ran", "{st}");
    let record = fx.record();
    assert!(record.contains("page:one\n"), "{record}");
    assert!(record.contains("built:one\n"), "{record}");
    assert!(!record.contains("two"), "{record}");
    assert_eq!(
        fx.git_runs(),
        fetches,
        "nothing is fetched at the claim: the branch is not read again"
    );

    // A new request is a new approval of the new head.
    std::fs::remove_file(fx.root.join("recipe-record")).unwrap();
    let id = fx.filed(RECIPE).await;
    let runner = step(runner).await;
    let job = fx.pending().await;
    assert_eq!(job["display"]["recipe"]["source"]["commit"], json!(second));
    assert_eq!(
        job["display"]["recipe"]["source"]["subject"],
        "Publish the second page"
    );
    assert_ne!(job["scope"]["tree"], json!(signed_tree));
    fx.approve(id).await;
    let _runner = step(runner).await;
    assert_eq!(fx.status(id).await["result"], "ran");
    assert!(fx.record().contains("page:two\n"));
    assert!(fx.record().contains("built:two\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tree_altered_on_disk_between_submit_and_claim_runs_nothing() {
    // In a deployed runner only root can write the tree. Here the test owns
    // it, and plays whoever could: every change is caught at the claim.
    let fx = Fx::new("altered").await;
    type Change = fn(&Path);
    let writable = |p: &Path| {
        let mode = if p.is_dir() { 0o700 } else { 0o600 };
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let changes: [(&str, Change); 4] = [
        ("a file's content", |tree| {
            std::fs::write(tree.join("build.sh"), "#!/bin/sh\nexit 0\n").unwrap()
        }),
        ("a file added", |tree| {
            std::fs::write(tree.join("extra"), "").unwrap()
        }),
        ("a file put behind a link", |tree| {
            std::fs::remove_file(tree.join("page")).unwrap();
            std::os::unix::fs::symlink("/etc/hosts", tree.join("page")).unwrap()
        }),
        ("the tree removed", |tree| {
            std::fs::remove_dir_all(tree).unwrap()
        }),
    ];
    let mut runner = fx.runner().await;
    for (what, change) in changes {
        let id = fx.filed(RECIPE).await;
        runner = step(runner).await;
        assert_eq!(fx.status(id).await["state"], "waiting", "{what}");
        let tree = fx.job_dir(id).join("tree");
        writable(&tree);
        writable(&tree.join("build.sh"));
        // Restored, so that only the change itself differs from what was
        // signed.
        std::fs::set_permissions(&tree, std::fs::Permissions::from_mode(0o750)).unwrap();
        std::fs::set_permissions(
            tree.join("build.sh"),
            std::fs::Permissions::from_mode(0o750),
        )
        .unwrap();
        change(&tree);
        fx.approve(id).await;
        runner = step(runner).await;
        let st = fx.status(id).await;
        assert_eq!(st["result"], "recipe_failed", "{what}: {st}");
        assert_eq!(st["failure"]["category"], "source_tree_changed", "{what}");
        assert_eq!(st["run"], Value::Null, "{what}: nothing was started");
    }
    assert_eq!(fx.record(), "", "the command never ran");
    assert_eq!(fx.secret_calls(), "", "and no secret was resolved");
    fx.assert_no_job_dirs();
    // With nothing altered the same steps run: the refusals above were for
    // the changes.
    let id = fx.filed(RECIPE).await;
    runner = step(runner).await;
    fx.approve(id).await;
    let _runner = step(runner).await;
    assert_eq!(fx.status(id).await["result"], "ran");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fetch_or_an_export_that_fails_ends_the_job_refused_before_anyone_is_asked() {
    let mut fx = Fx::new("fails").await;
    // A branch the remote does not have, a remote that is not there, and a
    // tree the runner will not export (it holds a symlink).
    g(&fx.remote, &["checkout", "--quiet", "-b", "linked"]);
    std::os::unix::fs::symlink("/etc/hosts", fx.remote.join("hosts")).unwrap();
    g(&fx.remote, &["add", "-A"]);
    g(&fx.remote, &["commit", "--quiet", "-m", "a link"]);
    g(&fx.remote, &["checkout", "--quiet", "main"]);
    let gone = fx.root.join("gone");
    let cases = [
        (source_table(&fx.remote, "release"), "source_fetch_failed"),
        (source_table(&gone, "main"), "source_fetch_failed"),
        (source_table(&fx.remote, "linked"), "source_tree_refused"),
    ];
    for (source, category) in cases {
        fx.cfg
            .recipes
            .insert(RECIPE.to_string(), recipe_table(&fx.root, &source));
        let runner = fx.runner().await;
        let id = fx.filed(RECIPE).await;
        let _runner = step(runner).await;
        let st = fx.status(id).await;
        assert_eq!(st["state"], "done", "{category}: {st}");
        assert_eq!(st["result"], "refused", "{category}: {st}");
        assert_eq!(st["failure"]["category"], category, "{st}");
        // A category and nothing else: no path, no text from the remote.
        let addresses = &st["failure"]["addresses"];
        assert!(addresses.is_null() || addresses == &json!([]), "{st}");
        assert!(st["failure"]["detail"].is_null(), "{st}");
        assert_eq!(
            fx.pending().await,
            Value::Null,
            "{category}: the approver was never asked"
        );
        let kinds = fx.ledger_kinds(id).await;
        assert!(
            !kinds.iter().any(|k| k == "recipe_waiting"),
            "{category}: {kinds:?}"
        );
        assert_eq!(kinds.last().map(String::as_str), Some("plan_refused"));
        // Nothing is left: no job directory and no record for the job.
        fx.assert_no_job_dirs();
        let jobs = fx.cfg.state_dir.join("recipes").join(RECIPE).join("jobs");
        let left = std::fs::read_dir(&jobs).map_or(0, |d| d.count());
        assert_eq!(left, 0, "{category}: no state is kept for a refused job");
    }
    assert_eq!(fx.record(), "");
    assert_eq!(fx.secret_calls(), "");
    // A refusal is not a decline: no cooldown stands in the way of the
    // next request, which is accepted.
    fx.filed(RECIPE).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bad_parameter_is_refused_before_anything_is_fetched() {
    let fx = Fx::new("param").await;
    let runner = fx.runner().await;
    let id = fx.filed_for(RECIPE, "elsewhere").await;
    let _runner = step(runner).await;
    let st = fx.status(id).await;
    assert_eq!(st["result"], "refused", "{st}");
    assert_eq!(st["failure"]["category"], "param_constraint", "{st}");
    assert_eq!(fx.git_runs(), 0, "a request refused anyway costs no fetch");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recipe_with_no_source_starts_no_git_and_is_on_the_wire_and_on_disk_what_it_was() {
    // Rollout rule 2, for this milestone: a runner none of whose recipes
    // has a source behaves as before. No git, no new directory.
    let mut fx = Fx::new("plain").await;
    fx.cfg.recipes.remove(RECIPE);
    let runner = fx.runner().await;
    let id = fx.filed(PLAIN).await;
    let runner = step(runner).await;
    let job = fx.pending().await;
    assert_eq!(job["scope"]["tree"], Value::Null);
    // Rollout rule 3, the other mix: what a runner sends for a recipe with
    // no source is exactly what a runner from before source trees sent, so
    // a daemon of either age sees no new field.
    let shown = job["display"]["recipe"].clone();
    assert!(shown.get("source").is_none(), "{shown}");
    let older: OlderRecipeDisplay = serde_json::from_value(shown.clone()).unwrap();
    assert_eq!(serde_json::to_value(&older).unwrap(), shown);
    // The job directory is the command's own, empty, as before: no tree
    // and no work directory in it.
    let job_dir = fx.job_dir(id);
    assert_eq!(mode(&job_dir), 0o700);
    assert_eq!(std::fs::read_dir(&job_dir).unwrap().count(), 0);
    fx.approve(id).await;
    let _runner = step(runner).await;
    let st = fx.status(id).await;
    assert_eq!(st["result"], "ran", "{st}");
    let record = fx.record();
    assert!(
        record.contains(&format!("pwd:{}\n", job_dir.display())),
        "{record}"
    );
    assert!(!record.contains("wrote:work"), "{record}");
    assert_eq!(fx.git_runs(), 0, "no git command was started");
    assert_eq!(fx.state_entries(), ["jobs", "recipes"]);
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_jobs_alive_at_once_each_have_their_own_tree_and_run_in_it() {
    // Two jobs of a recipe whose runs may overlap, with the branch moved
    // between them, and both alive at the same time: the first is running
    // (its command held) when the second is fetched and exported. Each has
    // a tree of its own from a repository of its own; the second export
    // does not touch the first job's tree; each runs in what it was
    // approved with.
    let mut fx = Fx::with("together", true).await;
    let mut table = fx.cfg.recipes[RECIPE].clone();
    table.parallel = true;
    fx.cfg.recipes.insert(RECIPE.to_string(), table);
    let hold = fx.root.join("recipe-record.hold");
    std::fs::write(&hold, b"").unwrap();

    let runner = fx.runner().await;
    let first = fx.filed(RECIPE).await;
    let runner = pass(runner).await;
    let first_tree = fx.pending().await["scope"]["tree"]
        .as_str()
        .unwrap()
        .to_owned();
    fx.approve(first).await;
    let mut runner = pass(runner).await;
    // The first command has started and is held.
    for _ in 0..3000 {
        if fx.record().contains("call\n") {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(fx.record(), "call\n", "the first command is running, held");
    assert_eq!(runner.running_recipes(), 1);

    // The branch moves, and a second request is fetched and exported
    // while the first job is still running in its tree.
    fx.push("two", "Publish the second page");
    let second = fx.filed(RECIPE).await;
    runner = pass(runner).await;
    let second_tree = fx.pending().await["scope"]["tree"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(first_tree, second_tree);
    // Both job directories exist together, each with its own tree and its
    // own digest, and neither holds anything of a fetch.
    let (a, b) = (fx.job_dir(first), fx.job_dir(second));
    assert_eq!(exec::source_tree_digest(&a).unwrap(), first_tree);
    assert_eq!(exec::source_tree_digest(&b).unwrap(), second_tree);
    assert_eq!(std::fs::read(a.join("tree/page")).unwrap(), b"one\n");
    assert_eq!(std::fs::read(b.join("tree/page")).unwrap(), b"two\n");
    for dir in [&a, &b] {
        assert!(!dir.join("fetch").exists() && !dir.join("template").exists());
    }
    assert_eq!(std::fs::read_dir(b.join("work")).unwrap().count(), 0);

    // Both run: the second is approved and started while the first is
    // still held, and then both are let go.
    fx.approve(second).await;
    runner = pass(runner).await;
    for _ in 0..3000 {
        if runner.running_recipes() == 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        runner = pass(runner).await;
    }
    assert_eq!(runner.running_recipes(), 2, "both commands are running");
    std::fs::remove_file(&hold).unwrap();
    let mut left = vec![first, second];
    for _ in 0..3000 {
        runner = pass(runner).await;
        let mut still = Vec::new();
        for id in &left {
            if fx.status(*id).await["state"] != "done" {
                still.push(*id);
            }
        }
        left = still;
        if left.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(left.is_empty(), "jobs never ended: {left:?}");
    for id in [first, second] {
        assert_eq!(fx.status(id).await["result"], "ran");
    }
    let record = fx.record();
    assert_eq!(record.matches("call\n").count(), 2, "{record}");
    // The two commands write one record at the same time, so their lines
    // may be interleaved: each fact is looked for by itself.
    for (dir, page) in [(&a, "one"), (&b, "two")] {
        let ran_in = format!("pwd:{}\n", dir.join("tree").display());
        assert_eq!(record.matches(&ran_in).count(), 1, "{record}");
        assert_eq!(record.matches(&format!("page:{page}\n")).count(), 1);
        assert_eq!(record.matches(&format!("built:{page}\n")).count(), 1);
    }
    fx.assert_no_job_dirs();
}
