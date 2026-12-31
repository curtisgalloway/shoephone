// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The recipe path as a deployed runner takes it: as root, on Linux, through
//! the real `bwrap`, with real drops to unprivileged users. The daemon is
//! real (in process), the approvals go through its real ceremony
//! (`common::softkey`), and nothing here turns the sandbox off.
//!
//! Every test is ignored by default and fails, rather than passes, on a host
//! that cannot run it. As root, on Linux:
//!
//! `cargo test --test linux_root -- --ignored --test-threads=1`
//!
//! It needs `/usr/bin/bwrap`, `/usr/bin/git`, a merged `/usr`, and these
//! users, each with a nonzero uid and gid of its own (the environment
//! variable overrides the name):
//!
//! | variable | default |
//! |---|---|
//! | `SHOEPHONE_TEST_REVIEW_USER` | `sp-review` |
//! | `SHOEPHONE_TEST_RECIPE_USER` | `sp-recipe` |
//! | `SHOEPHONE_TEST_RECIPE_USER2` | `sp-recipe2` |
//! | `SHOEPHONE_TEST_TERRAFORM_USER` | `sp-tf` |
//! | `SHOEPHONE_TEST_ROOT_GROUP_USER` | `sp-gid0` |
//!
//! The last one is a user whose primary group is root's (gid 0), for the
//! refusal of a recipe user that resolves to root.
//!
//! Delete the test users after the run, above all `sp-gid0`, before the host
//! holds real credentials, or run the suite on a disposable host.
//!
//! Scratch directories go under `SHOEPHONE_TEST_DIR` (default `/var/tmp`),
//! which every one of those users must be able to reach, and one test also
//! writes a directory of its own under `/usr/local/lib`. Both are removed.
//!
//! No test host has a `terraform`. The tests of a stop during a Terraform
//! step use a stand-in script, through the real sandbox.
#![cfg(target_os = "linux")]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::io::{BufRead, BufReader};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt, lchown};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use shoephone::api::{ApplyBody, TrustBody};
use shoephone::ca::UserCaFiles as _;
use shoephone::client::Client;
use shoephone::runner::approval::public_key_text;
use shoephone::runner::config::{ApprovalConfig, ApproverConfig, RecipeConfig, RunnerConfig};
use shoephone::runner::exec;
use shoephone::runner::run::Runner;
use ssh_key::rand_core::{OsRng, RngCore};

use common::*;

// ---------------------------------------------------------------------
// What the host must have

#[derive(Debug, Clone)]
struct User {
    name: String,
    uid: u32,
    gid: u32,
}

#[derive(Debug, Clone)]
struct Users {
    review: User,
    recipe: User,
    recipe2: User,
    terraform: User,
}

fn lookup(name: &str) -> Option<(u32, u32)> {
    let cname = CString::new(name).ok()?;
    // SAFETY: the name is NUL-terminated; the tests that call this do not
    // call getpwnam's writers, and the answer is copied out at once.
    let entry = unsafe { libc::getpwnam(cname.as_ptr()) };
    // SAFETY: a non-null answer points at a passwd entry.
    (!entry.is_null()).then(|| unsafe { ((*entry).pw_uid, (*entry).pw_gid) })
}

fn env_or(variable: &str, default: &str) -> String {
    std::env::var(variable).unwrap_or_else(|_| default.to_owned())
}

fn user(variable: &str, default: &str) -> (String, u32, u32) {
    let name = env_or(variable, default);
    // getpwnam's buffer is shared by the whole process.
    static LOOKUP: Mutex<()> = Mutex::new(());
    let _one = LOOKUP.lock().unwrap_or_else(|e| e.into_inner());
    let Some((uid, gid)) = lookup(&name) else {
        panic!("this test needs the user {name:?} ({variable}), which does not exist");
    };
    (name, uid, gid)
}

fn unprivileged(variable: &str, default: &str) -> User {
    let (name, uid, gid) = user(variable, default);
    assert!(
        uid != 0 && gid != 0,
        "the user {name:?} ({variable}) must have a nonzero uid and gid, not {uid}:{gid}"
    );
    User { name, uid, gid }
}

/// Fails unless this is root on a host that can run these tests.
fn require() -> Users {
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    assert_eq!(euid, 0, "this test must run as root, not uid {euid}");
    for program in [
        "/usr/bin/bwrap",
        "/usr/bin/git",
        "/usr/bin/sh",
        "/usr/bin/true",
        "/usr/bin/cat",
        "/usr/bin/ls",
        "/usr/bin/stat",
        "/usr/bin/date",
        "/usr/bin/sleep",
    ] {
        assert!(Path::new(program).exists(), "this test needs {program}");
    }
    assert!(
        std::fs::symlink_metadata("/bin").is_ok_and(|m| m.file_type().is_symlink()),
        "this test expects a merged /usr (/bin a symbolic link)"
    );
    let users = Users {
        review: unprivileged("SHOEPHONE_TEST_REVIEW_USER", "sp-review"),
        recipe: unprivileged("SHOEPHONE_TEST_RECIPE_USER", "sp-recipe"),
        recipe2: unprivileged("SHOEPHONE_TEST_RECIPE_USER2", "sp-recipe2"),
        terraform: unprivileged("SHOEPHONE_TEST_TERRAFORM_USER", "sp-tf"),
    };
    let all = [
        &users.review,
        &users.recipe,
        &users.recipe2,
        &users.terraform,
    ];
    assert_eq!(
        all.iter().map(|u| u.uid).collect::<BTreeSet<_>>().len(),
        all.len(),
        "the test users must have different uids: {users:?}"
    );
    assert_eq!(
        all.iter().map(|u| u.gid).collect::<BTreeSet<_>>().len(),
        all.len(),
        "the test users must have different primary groups: {users:?}"
    );
    users
}

/// Gives this process a supplementary group that no test user has, so that a
/// drop which kept groups would show one. glibc's `setgroups` changes every
/// thread, those of a runner started afterward included.
fn hold_a_group(users: &Users) {
    let planted: libc::gid_t = 64_999;
    for user in [
        &users.review,
        &users.recipe,
        &users.recipe2,
        &users.terraform,
    ] {
        assert_ne!(user.gid, planted, "{user:?}");
    }
    // SAFETY: the pointer is to one gid_t, and the count says one.
    let rc = unsafe { libc::setgroups(1, &planted) };
    assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
    for task in std::fs::read_dir("/proc/self/task").unwrap() {
        // A thread may end between the listing and the read.
        let Ok(status) = std::fs::read_to_string(task.unwrap().path().join("status")) else {
            continue;
        };
        let groups = status.lines().find_map(|l| l.strip_prefix("Groups:"));
        assert_eq!(groups.map(str::trim), Some("64999"), "{status}");
    }
}

// ---------------------------------------------------------------------
// Files

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn put(path: &Path, text: &[u8], mode: u32) {
    std::fs::write(path, text).unwrap();
    set_mode(path, mode);
}

fn make_dir(path: &Path, mode: u32) {
    std::fs::create_dir_all(path).unwrap();
    set_mode(path, mode);
}

fn owned_by(path: &Path) -> (u32, u32, u32) {
    let m = std::fs::symlink_metadata(path).unwrap();
    (m.uid(), m.gid(), m.mode() & 0o7777)
}

/// Gives `path` and everything under it to `user`, links as links.
fn chown_tree(path: &Path, user: &User) {
    if std::fs::symlink_metadata(path).unwrap().is_dir() {
        for entry in std::fs::read_dir(path).unwrap() {
            chown_tree(&entry.unwrap().path(), user);
        }
    }
    lchown(path, Some(user.uid), Some(user.gid)).unwrap();
}

/// A scratch directory every test user can pass through and none can list.
fn scratch_root(name: &str) -> (tempfile::TempDir, PathBuf) {
    let parent = env_or("SHOEPHONE_TEST_DIR", "/var/tmp");
    let tmp = tempfile::Builder::new()
        .prefix(&format!("shoephone-root-{name}-"))
        .tempdir_in(&parent)
        .unwrap();
    set_mode(tmp.path(), 0o711);
    let root = tmp.path().canonicalize().unwrap();
    for dir in root.ancestors() {
        assert!(
            std::fs::metadata(dir).unwrap().mode() & 0o001 != 0,
            "{} cannot be passed through by other users; set SHOEPHONE_TEST_DIR",
            dir.display()
        );
    }
    (tmp, root)
}

/// The pids of the processes whose command line is exactly `args`.
fn processes_running(args: &[&str]) -> Vec<u32> {
    let wanted: Vec<u8> = args
        .iter()
        .flat_map(|a| a.bytes().chain(std::iter::once(0)))
        .collect();
    std::fs::read_dir("/proc")
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse::<u32>().ok())
        .filter(|pid| std::fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|c| c == wanted))
        .collect()
}

/// Waits up to `limit` for `done` to be true.
async fn wait_for(what: &str, limit: Duration, mut done: impl FnMut() -> bool) {
    let until = Instant::now() + limit;
    while !done() {
        assert!(Instant::now() < until, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

// ---------------------------------------------------------------------
// Recipes

/// A `[recipes.<name>]` table. `script_env` is the lines of its `[env]`
/// table, `results` the names of its result fields, `more` further lines
/// placed after them (a `[source]` table).
fn recipe_text(
    program: &Path,
    user: &User,
    script_env: &[(&str, String)],
    results: &[&str],
    more: &str,
) -> String {
    let mut text = format!(
        "description = \"A test recipe\"\nprogram = {:?}\nuser = {:?}\ntimeout_minutes = 2\n",
        program.display().to_string(),
        user.name
    );
    text.push_str("[env]\n");
    for (name, value) in script_env {
        text.push_str(&format!("{name} = {{ value = {value:?} }}\n"));
    }
    text.push_str("[result]\n");
    for name in results {
        text.push_str(&format!("{name} = {{ pattern = \".*\" }}\n"));
    }
    text.push_str(more);
    text
}

fn source_table(remote: &Path) -> String {
    format!(
        "[source]\nremote = {:?}\nbranch = \"main\"\n",
        format!("file://{}", remote.display())
    )
}

/// A script for the sandbox: `sh` by its path under `/usr`, so that only the
/// test of the `#!/bin/sh` line depends on the sandbox's `/bin`.
fn script(body: &str) -> String {
    format!("#!/usr/bin/sh\nPATH=/usr/bin\n{body}")
}

fn install_tool(root: &Path, name: &str, body: &str) -> PathBuf {
    let path = root.join(name);
    put(&path, script(body).as_bytes(), 0o755);
    path
}

// ---------------------------------------------------------------------
// A repository to fetch from

/// git as the remote's author uses it, with no configuration from the host.
fn g(dir: &Path, args: &[&str]) {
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
}

/// A repository on `main` with one commit of what `fill` writes, given to
/// the review user: git refuses to serve a repository that is neither its
/// own user's nor named safe, and the runner reads no git configuration.
fn remote_repository(root: &Path, review: &User, fill: impl FnOnce(&Path)) -> PathBuf {
    let remote = root.join("remote");
    make_dir(&remote, 0o755);
    g(&remote, &["init", "--quiet", "-b", "main"]);
    fill(&remote);
    g(&remote, &["add", "-A"]);
    g(&remote, &["commit", "--quiet", "-m", "A test revision"]);
    chown_tree(&remote, review);
    remote
}

// ---------------------------------------------------------------------
// The fixture: a daemon and a runner

struct Fx {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    base: String,
    cfg: RunnerConfig,
    device: Arc<Mutex<softkey::Enrolled>>,
    _daemon: Arc<shoephone::server::Daemon>,
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into()
}

impl Fx {
    /// A daemon and a runner configuration with the recipes `recipes`
    /// returns for this fixture's scratch directory: names and tables.
    async fn new(
        name: &str,
        users: &Users,
        recipes: impl FnOnce(&Path) -> Vec<(&'static str, String)>,
    ) -> Fx {
        Fx::with_projects(name, users, &[], recipes).await
    }

    /// [`Fx::new`], with a daemon that also has `projects`: names, each
    /// with its runner.
    async fn with_projects(
        name: &str,
        users: &Users,
        projects: &[(&str, &str)],
        recipes: impl FnOnce(&Path) -> Vec<(&'static str, String)>,
    ) -> Fx {
        let (tmp, root) = scratch_root(name);
        let tables = recipes(&root);
        let key = runner_key();
        let daemon_dir = root.join("daemon");
        make_dir(&daemon_dir, 0o700);
        let ca_key = daemon_dir.join("user_ca");
        shoephone::ca::UserCa::generate("test CA")
            .unwrap()
            .write_openssh_file(&ca_key)
            .unwrap();
        let mut config = test_config(&daemon_dir, &ca_key, None, projects, &[("r1", &key)]);
        for (recipe, _) in &tables {
            config.recipes.insert(
                recipe.to_string(),
                shoephone::config::RecipeConfig {
                    runner: "r1".into(),
                    parallel: false,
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
        set_mode(&key_file, 0o600);
        // As a deployment installs it: passable by the worker users.
        make_dir(&root.join("state"), 0o711);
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
            review_user: users.review.name.clone(),
            terraform_user: users.terraform.name.clone(),
            secret_command: vec!["/usr/bin/false".into()],
            secret_env: Vec::new(),
            terraform_timeout_minutes: 1,
            max_running_recipes: 4,
            poll_seconds: 2,
            projects: BTreeMap::new(),
            recipes: tables
                .iter()
                .map(|(recipe, text)| {
                    let table: RecipeConfig = toml::from_str(text).unwrap();
                    (recipe.to_string(), table)
                })
                .collect(),
            approval: Some(ApprovalConfig {
                rp_id: "localhost".into(),
                origins: vec!["http://localhost".into()],
                allow_synced_credentials: false,
                max_age_minutes: 15,
                terraform: Default::default(),
            }),
            approvers: [("phone".to_string(), approver)].into(),
        };
        Fx {
            _tmp: tmp,
            root,
            base: client.base().to_owned(),
            cfg,
            device: Arc::new(Mutex::new(device)),
            _daemon: daemon,
        }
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

    /// File a request for `recipe` that must be accepted; returns its id.
    async fn filed(&self, recipe: &str) -> u64 {
        let url = format!("{}/api/run", self.base);
        let body = json!({
            "recipe": recipe,
            "params": "",
            "reason": "Linux sandbox test",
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

    async fn status(&self, id: u64) -> Value {
        self.get(&format!("/api/job/{id}")).await
    }

    async fn approve(&self, id: u64) {
        let (device, base) = (self.device.clone(), self.base.clone());
        blocking(move || device.lock().unwrap().approve(&base, id)).await;
    }

    fn job_dir(&self, id: u64) -> PathBuf {
        self.cfg.state_dir.join("jobs").join(id.to_string())
    }

    /// What the command printed, for a failing test's message.
    fn log(&self, recipe: &str, id: u64) -> String {
        std::fs::read_to_string(self.cfg.log_dir.join(recipe).join(format!("{id}.log")))
            .unwrap_or_else(|e| format!("(no log: {e})"))
    }

    /// File, submit, and check that the job waits for its approval.
    async fn submitted(&self, runner: Runner, recipe: &str) -> (Runner, u64) {
        let id = self.filed(recipe).await;
        let runner = step(runner).await;
        let st = self.status(id).await;
        assert_eq!(st["state"], "waiting", "{st}");
        (runner, id)
    }

    /// The job's status, which must say the command ran and exited 0, and
    /// its result fields.
    async fn ran(&self, recipe: &str, id: u64) -> BTreeMap<String, String> {
        let st = self.status(id).await;
        assert_eq!(
            st["result"],
            "ran",
            "{st}\n--- the command's log ---\n{}",
            self.log(recipe, id)
        );
        serde_json::from_value(st["run"]["fields"].clone()).unwrap()
    }

    /// One request, approved and run to its end.
    async fn run_once(&self, recipe: &str) -> (u64, BTreeMap<String, String>) {
        let runner = self.runner().await;
        let (runner, id) = self.submitted(runner, recipe).await;
        self.approve(id).await;
        let _runner = step(runner).await;
        (id, self.ran(recipe, id).await)
    }

    fn assert_no_job_dirs(&self) {
        let left: Vec<_> = std::fs::read_dir(self.cfg.state_dir.join("jobs"))
            .map(|d| d.filter_map(|e| e.ok()).map(|e| e.path()).collect())
            .unwrap_or_default();
        assert!(left.is_empty(), "job directories left: {left:?}");
    }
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

/// One pass of the loop and nothing more.
async fn pass(mut runner: Runner) -> Runner {
    blocking(move || {
        runner.step().unwrap();
        runner
    })
    .await
}

// ---------------------------------------------------------------------
// A plain recipe

/// What a command reports about who and where it is.
const WHO: &str = "printf 'uid=%s\\n' \"$(id -u)\" >&3\n\
printf 'gid=%s\\n' \"$(id -g)\" >&3\n\
printf 'groups=%s\\n' \"$(id -G)\" >&3\n\
printf 'pwd=%s\\n' \"$PWD\" >&3\n";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root on Linux with bwrap, git, and the test users"]
async fn a_recipe_runs_from_request_to_ran_as_its_own_user() {
    let users = require();
    let fx = Fx::new("own-user", &users, |root| {
        let tool = install_tool(root, "tool", WHO);
        let table = recipe_text(
            &tool,
            &users.recipe,
            &[],
            &["uid", "gid", "groups", "pwd"],
            "",
        );
        vec![("who", table)]
    })
    .await;
    hold_a_group(&users);
    let version = Command::new("/usr/bin/bwrap")
        .arg("--version")
        .output()
        .unwrap();
    // Seen with --nocapture: the version this run is evidence for.
    eprintln!(
        "installed: {}",
        String::from_utf8_lossy(&version.stdout).trim()
    );
    let (id, fields) = fx.run_once("who").await;
    let ids = (users.recipe.uid.to_string(), users.recipe.gid.to_string());
    assert_eq!(fields["uid"], ids.0);
    assert_eq!(fields["gid"], ids.1);
    assert_eq!(fields["groups"], ids.1, "no supplementary group");
    assert_eq!(fields["pwd"], fx.job_dir(id).display().to_string());
    assert!(fx.log("who", id).contains("== exit 0"));
    fx.assert_no_job_dirs();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root on Linux with bwrap, git, and the test users"]
async fn a_script_that_starts_with_bin_sh_runs_in_the_sandbox() {
    // The interpreter line most scripts have, and the one the executor's own
    // fixture has. It needs the sandbox to have /bin, not only /usr.
    let users = require();
    let fx = Fx::new("bin-sh", &users, |root| {
        let tool = root.join("tool");
        put(&tool, b"#!/bin/sh\nprintf 'ok=yes\\n' >&3\n", 0o755);
        vec![("binsh", recipe_text(&tool, &users.recipe, &[], &["ok"], ""))]
    })
    .await;
    let (_, fields) = fx.run_once("binsh").await;
    assert_eq!(fields["ok"], "yes");
}

/// `probe <path>`: whether the command can open it for reading.
const PROBE: &str = "probe() {\n\
  if (: < \"$1\") 2>/dev/null; then echo ok\n\
  elif [ -e \"$1\" ]; then echo denied\n\
  else echo missing\n\
  fi\n\
}\n";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root on Linux with bwrap, git, and the test users"]
async fn the_command_cannot_read_the_runners_key_config_state_or_another_jobs_directory() {
    let users = require();
    // Each place holds a root-only marker and one everybody may read, in
    // directories the recipe's user could pass through (`other_job_own` is
    // that user's own): the sandbox is what hides them.
    const PLACES: [&str; 6] = [
        "key",
        "config",
        "state",
        "other_job",
        "other_job_own",
        "daemon",
    ];
    let paths = |root: &Path| -> Vec<(String, PathBuf)> {
        let job = root.join("state/jobs/999999");
        let same_user_job = root.join("state/jobs/999998");
        let dirs = [
            ("key", root.to_path_buf(), "runner.key"),
            ("config", root.to_path_buf(), "runner.toml"),
            ("state", root.join("state"), "marker"),
            ("other_job", job, "marker"),
            ("other_job_own", same_user_job, "marker"),
            ("daemon", root.join("daemon"), "user_ca"),
        ];
        dirs.into_iter()
            .flat_map(|(name, dir, file)| {
                [
                    (name.to_string(), dir.join(file)),
                    (format!("{name}_public"), dir.join(format!("{file}.public"))),
                ]
            })
            .collect()
    };
    let results: Vec<String> = paths(Path::new("/"))
        .into_iter()
        .map(|(name, _)| name)
        .chain(["own_program".to_string()])
        .collect();
    let fx = Fx::new("hidden", &users, |root| {
        let body = format!(
            "{PROBE}for name in {}; do\n\
             \x20 eval \"path=\\$P_$name\"\n\
             \x20 printf '%s=%s\\n' \"$name\" \"$(probe \"$path\")\" >&3\n\
             done\n\
             printf 'own_program=%s\\n' \"$(probe \"$0\")\" >&3\n",
            paths(root)
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>()
                .join(" ")
        );
        let tool = install_tool(root, "tool", &body);
        let env: Vec<(String, String)> = paths(root)
            .into_iter()
            .map(|(name, path)| (format!("P_{name}"), path.display().to_string()))
            .collect();
        let env: Vec<(&str, String)> = env.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
        let names: Vec<&str> = results.iter().map(String::as_str).collect();
        vec![(
            "hidden",
            recipe_text(&tool, &users.recipe, &env, &names, ""),
        )]
    })
    .await;
    assert_eq!(results.len(), PLACES.len() * 2 + 1);
    // After the startup, which clears `jobs`.
    let runner = fx.runner().await;
    let jobs = fx.cfg.state_dir.join("jobs");
    make_dir(&jobs, 0o711);
    make_dir(&jobs.join("999999"), 0o711);
    // Not the mode a daemon keeps: passable here so that only the sandbox
    // hides what is in it.
    set_mode(&fx.root.join("daemon"), 0o711);
    make_dir(&jobs.join("999998"), 0o700);
    for (name, path) in paths(&fx.root) {
        // The key and the CA key are there already, root's and 0600.
        if !path.exists() {
            let mode = if name.ends_with("_public") {
                0o644
            } else {
                0o600
            };
            put(&path, b"marker\n", mode);
        }
    }
    chown_tree(&jobs.join("999998"), &users.recipe);
    let (runner, id) = fx.submitted(runner, "hidden").await;
    fx.approve(id).await;
    let _runner = step(runner).await;
    let fields = fx.ran("hidden", id).await;
    assert_eq!(fields["own_program"], "ok", "the probe can say ok");
    for (name, path) in paths(&fx.root) {
        assert!(path.exists(), "the marker is really there: {path:?}");
        assert_eq!(
            fields[&name],
            "missing",
            "{name} ({}) is there for the command",
            path.display()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root on Linux with bwrap, git, and the test users"]
async fn the_command_gets_only_descriptors_zero_to_three_while_the_runner_holds_another() {
    let users = require();
    let fx = Fx::new("fds", &users, |root| {
        // The last number, 4, is the one `ls` opens to read the directory.
        let body = "printf 'fds=%s\\n' \"$(ls /proc/self/fd | tr '\\n' ,)\" >&3\n";
        let tool = install_tool(root, "tool", body);
        vec![("fds", recipe_text(&tool, &users.recipe, &[], &["fds"], ""))]
    })
    .await;
    let marker = fx.root.join("held");
    put(&marker, b"root only\n", 0o600);
    let file = std::fs::File::open(&marker).unwrap();
    // A duplicate with no close-on-exec, as a parent process might hand one
    // down.
    // SAFETY: fcntl on a descriptor held here.
    let held = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD, 200) };
    assert!(held >= 200, "{}", std::io::Error::last_os_error());
    // A plain child inherits it, so its absence below means something.
    let plain = Command::new("/usr/bin/ls")
        .arg("/proc/self/fd")
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&plain.stdout)
            .lines()
            .any(|l| l == held.to_string()),
        "the descriptor is inheritable"
    );
    let (_, fields) = fx.run_once("fds").await;
    // SAFETY: held was made above and is closed once.
    unsafe { libc::close(held) };
    assert_eq!(fields["fds"], "0,1,2,3,4,");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root on Linux with bwrap, git, and the test users"]
async fn a_program_replaced_between_the_approval_and_the_claim_runs_nothing() {
    let users = require();
    let body = "printf 'ran=approved\\n' >&3\n";
    let fx = Fx::new("replaced", &users, |root| {
        let tool = install_tool(root, "tool", body);
        vec![(
            "staged",
            recipe_text(&tool, &users.recipe, &[], &["ran"], ""),
        )]
    })
    .await;
    let tool = fx.root.join("tool");
    let runner = fx.runner().await;
    let (runner, id) = fx.submitted(runner, "staged").await;
    fx.approve(id).await;
    put(
        &tool,
        script("printf 'ran=replaced\\n' >&3\n").as_bytes(),
        0o755,
    );
    let runner = step(runner).await;
    let st = fx.status(id).await;
    assert_eq!(st["result"], "recipe_failed", "{st}");
    assert_eq!(st["failure"]["category"], "recipe_changed", "{st}");
    assert_eq!(st["run"], Value::Null, "nothing was started");
    fx.assert_no_job_dirs();
    // Unchanged, the script runs.
    put(&tool, script(body).as_bytes(), 0o755);
    let (runner, id) = fx.submitted(runner, "staged").await;
    fx.approve(id).await;
    let _runner = step(runner).await;
    assert_eq!(fx.ran("staged", id).await["ran"], "approved");
}

/// What a command reports about the file it is running from.
const SELF: &str = "printf 'file=%s\\n' \"$(stat -c %d:%i \"$0\")\" >&3\n\
printf 'mode=%s\\n' \"$(stat -c %a \"$0\")\" >&3\n\
if (printf x >> \"$0\") 2>/dev/null; then echo written=yes >&3; else echo written=no >&3; fi\n\
printf 'uid=%s\\n' \"$(id -u)\" >&3\n";

/// Runs the recipe whose program is `tool` and checks that what ran was the
/// runner's read-only copy, mounted at the program's own path.
async fn runs_from_a_copy(fx: &Fx, tool: &Path, user: &User) {
    let before = std::fs::read(tool).unwrap();
    let meta = std::fs::metadata(tool).unwrap();
    let (_, fields) = fx.run_once("staged").await;
    assert_ne!(
        fields["file"],
        format!("{}:{}", meta.dev(), meta.ino()),
        "the command ran the file on disk, not the verified copy"
    );
    assert_eq!(fields["mode"], "555");
    assert_eq!(fields["written"], "no");
    assert_eq!(fields["uid"], user.uid.to_string());
    assert_eq!(std::fs::read(tool).unwrap(), before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root on Linux with bwrap, git, and the test users"]
async fn the_program_that_runs_is_a_read_only_copy_mounted_at_its_own_path() {
    let users = require();
    let fx = Fx::new("copy", &users, |root| {
        let tool = install_tool(root, "tool", SELF);
        let results = ["file", "mode", "written", "uid"];
        vec![(
            "staged",
            recipe_text(&tool, &users.recipe, &[], &results, ""),
        )]
    })
    .await;
    runs_from_a_copy(&fx, &fx.root.join("tool"), &users.recipe).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root on Linux with bwrap, git, and the test users"]
async fn a_program_under_usr_is_mounted_over_the_read_only_system() {
    let users = require();
    let dir = tempfile::Builder::new()
        .prefix("shoephone-test-")
        .tempdir_in("/usr/local/lib")
        .unwrap();
    set_mode(dir.path(), 0o755);
    let tool = install_tool(dir.path(), "tool", SELF);
    let fx = Fx::new("usr", &users, |_| {
        let results = ["file", "mode", "written", "uid"];
        vec![(
            "staged",
            recipe_text(&tool, &users.recipe, &[], &results, ""),
        )]
    })
    .await;
    runs_from_a_copy(&fx, &tool, &users.recipe).await;
}

/// Files a request for a recipe whose user is `user` and checks that it ends
/// `plan_failed` with `category`, before anyone is asked.
async fn refused_for_its_user(name: &str, users: &Users, user: &User, category: &str) {
    let fx = Fx::new(name, users, |root| {
        let tool = install_tool(root, "tool", WHO);
        vec![("who", recipe_text(&tool, user, &[], &["uid"], ""))]
    })
    .await;
    let runner = fx.runner().await;
    let id = fx.filed("who").await;
    let _runner = step(runner).await;
    let st = fx.status(id).await;
    assert_eq!(st["result"], "plan_failed", "{st}");
    assert_eq!(st["failure"]["category"], category, "{st}");
    assert_eq!(fx.get("/api/pending").await["job"], Value::Null);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root on Linux with bwrap, git, and the test users"]
async fn a_recipe_user_that_resolves_to_root_is_refused_before_anyone_is_asked() {
    let users = require();
    // Loading a recipe refuses only the name `root`. This user has another
    // name and resolves to root's group, or to root's uid.
    let (name, uid, gid) = user("SHOEPHONE_TEST_ROOT_GROUP_USER", "sp-gid0");
    assert!(
        uid == 0 || gid == 0,
        "the user {name:?} must have uid 0 or gid 0, not {uid}:{gid}"
    );
    assert_ne!(name, "root");
    let aliased = User { name, uid, gid };
    refused_for_its_user("root-user", &users, &aliased, "recipe_user_root").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root on Linux with bwrap, git, and the test users"]
async fn a_recipe_user_that_does_not_exist_is_refused_before_anyone_is_asked() {
    let users = require();
    let nobody = User {
        name: "sp-no-such-user".into(),
        uid: 0,
        gid: 0,
    };
    refused_for_its_user("no-user", &users, &nobody, "recipe_user_unknown").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root on Linux with bwrap, git, and the test users"]
async fn two_recipes_run_at_once_as_two_different_users() {
    let users = require();
    let fx = Fx::new("two", &users, |root| {
        let body = "printf 'uid=%s\\n' \"$(id -u)\" >&3\n\
                    printf 'start=%s\\n' \"$(date +%s%N)\" >&3\n\
                    sleep 6\n\
                    printf 'end=%s\\n' \"$(date +%s%N)\" >&3\n";
        let tool = install_tool(root, "tool", body);
        let results = ["uid", "start", "end"];
        vec![
            (
                "job-a",
                recipe_text(&tool, &users.recipe, &[], &results, ""),
            ),
            (
                "job-b",
                recipe_text(&tool, &users.recipe2, &[], &results, ""),
            ),
        ]
    })
    .await;
    let runner = fx.runner().await;
    let (runner, a) = fx.submitted(runner, "job-a").await;
    fx.approve(a).await;
    let runner = pass(runner).await;
    assert_eq!(runner.running_recipes(), 1);
    let b = fx.filed("job-b").await;
    let runner = pass(runner).await;
    fx.approve(b).await;
    let mut runner = pass(runner).await;
    for _ in 0..100 {
        if runner.running_recipes() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        runner = pass(runner).await;
    }
    assert_eq!(runner.running_recipes(), 2, "both commands are running");
    let _runner = blocking(move || {
        let mut runner = runner;
        runner.test_hooks_settle().unwrap();
        runner
    })
    .await;
    let (first, second) = (fx.ran("job-a", a).await, fx.ran("job-b", b).await);
    assert_eq!(first["uid"], users.recipe.uid.to_string());
    assert_eq!(second["uid"], users.recipe2.uid.to_string());
    let at = |f: &BTreeMap<String, String>, k: &str| -> u128 { f[k].parse().unwrap() };
    assert!(
        at(&first, "start") < at(&second, "end") && at(&second, "start") < at(&first, "end"),
        "the runs did not overlap: {first:?} {second:?}"
    );
    fx.assert_no_job_dirs();
}

// ---------------------------------------------------------------------
// A recipe with a source

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root on Linux with bwrap, git, and the test users"]
async fn a_source_recipe_runs_in_a_tree_it_can_read_and_not_write() {
    let users = require();
    let fx = Fx::new("source", &users, |root| {
        let remote = remote_repository(root, &users.review, |repo| {
            put(&repo.join("page"), b"one\n", 0o644);
            put(
                &repo.join("build.sh"),
                b"#!/usr/bin/sh\necho built\n",
                0o755,
            );
        });
        let body = "printf 'uid=%s\\n' \"$(id -u)\" >&3\n\
            printf 'pwd=%s\\n' \"$PWD\" >&3\n\
            printf 'dir_stat=%s\\n' \"$(stat -c %u:%g:%a .)\" >&3\n\
            printf 'page_stat=%s\\n' \"$(stat -c %u:%g:%a page)\" >&3\n\
            printf 'script_stat=%s\\n' \"$(stat -c %u:%g:%a build.sh)\" >&3\n\
            printf 'page=%s\\n' \"$(cat page)\" >&3\n\
            printf 'built=%s\\n' \"$(./build.sh)\" >&3\n\
            printf 'create=%s\\n' \"$( (: > ./new) 2>&1 )\" >&3\n\
            if (printf x >> page) 2>/dev/null; then echo append=yes >&3; else echo append=no >&3; fi\n\
            if (printf out > ../work/output) 2>/dev/null; then echo work=yes >&3; else echo work=no >&3; fi\n";
        let tool = install_tool(root, "tool", body);
        let results = [
            "uid",
            "pwd",
            "dir_stat",
            "page_stat",
            "script_stat",
            "page",
            "built",
            "create",
            "append",
            "work",
        ];
        let source = source_table(&remote);
        vec![(
            "site",
            recipe_text(&tool, &users.recipe, &[], &results, &source),
        )]
    })
    .await;
    let runner = fx.runner().await;
    let (runner, id) = fx.submitted(runner, "site").await;

    // While the request waits: nothing of the fetch is left, the tree is
    // root's with the recipe's group, and the one directory that is the
    // recipe's user's own is `work`.
    let job = fx.job_dir(id);
    let tree = job.join("tree");
    assert!(!job.join("fetch").exists(), "the fetch directory is left");
    assert!(!job.join("template").exists());
    let gid = users.recipe.gid;
    let (uid, _, mode) = owned_by(&job);
    assert_eq!((uid, mode), (0, 0o711));
    assert_eq!(owned_by(&tree), (0, gid, 0o750));
    assert_eq!(owned_by(&tree.join("page")), (0, gid, 0o640));
    assert_eq!(owned_by(&tree.join("build.sh")), (0, gid, 0o750));
    assert_eq!(owned_by(&job.join("work")), (users.recipe.uid, gid, 0o700));
    // Outside the sandbox: the recipe's user reads the tree, and the review
    // user, who ran git, does not.
    let reads = |user: &User| {
        Command::new("/usr/bin/cat")
            .arg(tree.join("page"))
            .uid(user.uid)
            .gid(user.gid)
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(reads(&users.recipe));
    assert!(!reads(&users.review));

    fx.approve(id).await;
    let _runner = step(runner).await;
    let fields = fx.ran("site", id).await;
    assert_eq!(fields["uid"], users.recipe.uid.to_string());
    assert_eq!(fields["pwd"], tree.display().to_string());
    // In the sandbox's user namespace only the recipe's user is mapped, so
    // root's files show the kernel's overflow uid.
    let overflow = std::fs::read_to_string("/proc/sys/fs/overflowuid").unwrap();
    for (field, mode) in [
        ("dir_stat", "750"),
        ("page_stat", "640"),
        ("script_stat", "750"),
    ] {
        let parts: Vec<&str> = fields[field].split(':').collect();
        assert!(
            parts[0] == "0" || parts[0] == overflow.trim(),
            "{field}: {parts:?}"
        );
        assert_eq!(parts[1..], [gid.to_string().as_str(), mode], "{field}");
    }
    assert_eq!(fields["page"], "one");
    assert_eq!(fields["built"], "built");
    assert!(
        fields["create"].contains("Read-only file system"),
        "the tree is not mounted read-only: {}",
        fields["create"]
    );
    assert_eq!(fields["append"], "no");
    assert_eq!(fields["work"], "yes");
    fx.assert_no_job_dirs();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root on Linux with bwrap, git, and the test users"]
async fn a_source_tree_with_a_symbolic_link_is_refused_whole() {
    let users = require();
    let fx = Fx::new("link", &users, |root| {
        let remote = remote_repository(root, &users.review, |repo| {
            put(&repo.join("page"), b"one\n", 0o644);
            std::os::unix::fs::symlink("/etc/hosts", repo.join("hosts")).unwrap();
        });
        let tool = install_tool(root, "tool", WHO);
        let source = source_table(&remote);
        vec![(
            "site",
            recipe_text(&tool, &users.recipe, &[], &["uid"], &source),
        )]
    })
    .await;
    let runner = fx.runner().await;
    let id = fx.filed("site").await;
    let _runner = step(runner).await;
    let st = fx.status(id).await;
    assert_eq!(st["result"], "refused", "{st}");
    assert_eq!(st["failure"]["category"], "source_tree_refused", "{st}");
    assert_eq!(fx.get("/api/pending").await["job"], Value::Null);
    fx.assert_no_job_dirs();
}

#[test]
#[ignore = "needs root on Linux with bwrap, git, and the test users"]
fn git_runs_as_the_review_user_with_nothing_inherited_and_leaves_no_child_behind() {
    // A variable of the runner's own that git must not be handed.
    // SAFETY: this suite is run with --test-threads=1 and no runtime has been
    // built yet, so no other thread is reading or writing the environment.
    unsafe { std::env::set_var(SENTINEL, "1") };
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(git_inherits_nothing());
}

const SENTINEL: &str = "SHOEPHONE_TEST_SENTINEL";

async fn git_inherits_nothing() {
    let users = require();
    // A sleep no other test starts.
    const LEFT: &str = "291";
    let mut fx = Fx::new("git-user", &users, |root| {
        let remote = remote_repository(root, &users.review, |repo| {
            put(&repo.join("page"), b"one\n", 0o644);
        });
        let tool = install_tool(root, "tool", WHO);
        let source = source_table(&remote);
        vec![(
            "site",
            recipe_text(&tool, &users.recipe, &[], &["uid"], &source),
        )]
    })
    .await;
    // git, behind a script that notes who runs it and what it was handed,
    // and that leaves a process behind at the fetch.
    let notes = fx.root.join("notes");
    make_dir(&notes, 0o777);
    let wrapper = fx.root.join("git-wrapper");
    let calls = notes.join("calls");
    let names = notes.join("env");
    let leftover = notes.join("leftover");
    put(
        &wrapper,
        script(&format!(
            "verb=unknown\n\
             for a in \"$@\"; do\n\
             \x20 case \"$a\" in init|fetch|rev-parse|log|archive) verb=$a; break ;; esac\n\
             done\n\
             printf '%s %s %s %s %s\\n' \"$verb\" \"$(id -u)\" \"$(id -g)\" \
             \"$(id -G | tr ' ' +)\" \"$(ls /proc/self/fd | tr '\\n' ,)\" >> '{calls}'\n\
             env | sed 's/=.*//' >> '{names}'\n\
             if [ \"$verb\" = fetch ]; then\n\
             \x20 sleep {LEFT} > /dev/null 2>&1 &\n\
             \x20 echo $! > '{leftover}'\n\
             fi\n\
             exec /usr/bin/git \"$@\"\n",
            calls = calls.display(),
            leftover = leftover.display(),
            names = names.display(),
        ))
        .as_bytes(),
        0o755,
    );
    fx.cfg.git = wrapper;
    let file = std::fs::File::open(fx.root.join("runner.key")).unwrap();
    // SAFETY: fcntl on a descriptor held here.
    let held = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD, 200) };
    assert!(held >= 200, "{}", std::io::Error::last_os_error());
    hold_a_group(&users);
    let runner = fx.runner().await;
    let (_runner, _) = fx.submitted(runner, "site").await;
    // SAFETY: held was made above and is closed once.
    unsafe { libc::close(held) };

    let names = std::fs::read_to_string(&names).unwrap();
    assert!(names.lines().any(|n| n == "GIT_CONFIG_NOSYSTEM"), "{names}");
    assert!(!names.lines().any(|n| n == SENTINEL), "{names}");
    let said = std::fs::read_to_string(&calls).unwrap();
    let review = &users.review;
    let mut verbs = BTreeSet::new();
    for line in said.lines() {
        let parts: Vec<&str> = line.split(' ').collect();
        verbs.insert(parts[0]);
        assert_eq!(parts[1], review.uid.to_string(), "uid: {line}");
        assert_eq!(parts[2], review.gid.to_string(), "gid: {line}");
        assert_eq!(parts[3], review.gid.to_string(), "groups: {line}");
        assert_eq!(parts[4], "0,1,2,3,", "descriptors: {line}");
    }
    assert_eq!(
        verbs,
        BTreeSet::from(["archive", "fetch", "init", "log", "rev-parse"]),
        "{said}"
    );
    let pid: u32 = std::fs::read_to_string(&leftover)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    wait_for(
        "the process git left behind to be killed",
        Duration::from_secs(5),
        || !std::fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|c| c.starts_with(b"sleep\0")),
    )
    .await;
    assert!(processes_running(&["sleep", LEFT]).is_empty());
}

/// A repository whose one file is `bytes` bytes that do not compress.
fn incompressible_remote(root: &Path, review: &User, bytes: usize) -> String {
    let remote = remote_repository(root, review, |repo| {
        let mut data = vec![0u8; bytes];
        OsRng.fill_bytes(&mut data);
        put(&repo.join("noise"), &data, 0o644);
    });
    format!("file://{}", remote.display())
}

/// [`exec::fetch_source`] as the root process calls it, with git as the
/// review user, into a new job directory. Returns the refusal's category.
fn fetched(
    fx: &Fx,
    remote: &str,
    job: &str,
    users: &Users,
    limits: &exec::SourceLimits,
) -> Result<(), String> {
    let job_dir = fx.root.join(job);
    make_dir(&job_dir, 0o700);
    exec::fetch_source(
        &fx.cfg,
        remote,
        "main",
        &job_dir,
        Some(users.recipe.gid),
        limits,
    )
    .map(|_| ())
    .map_err(|f| f.category)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root on Linux with bwrap, git, and the test users"]
async fn a_fetch_is_stopped_at_the_file_size_limit() {
    let users = require();
    let fx = Fx::new("fsize", &users, |_| Vec::new()).await;
    let remote = incompressible_remote(&fx.root, &users.review, 512 * 1024);
    let mut limits = exec::SourceLimits::with_fetch_timeout(Duration::from_secs(60));
    assert_eq!(fetched(&fx, &remote, "whole", &users, &limits), Ok(()));
    limits.pack_bytes = 64 * 1024;
    assert_eq!(
        fetched(&fx, &remote, "cut", &users, &limits),
        Err("source_fetch_failed".to_string())
    );
    assert!(!fx.root.join("cut/fetch").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root on Linux with bwrap, git, and the test users"]
async fn a_fetch_is_stopped_when_its_repository_grows_past_its_bound() {
    let users = require();
    let mut fx = Fx::new("watch", &users, |_| Vec::new()).await;
    let remote = incompressible_remote(&fx.root, &users.review, 1024);
    // A fetch that cannot end by itself in time: it goes past the bound and
    // then sleeps, so only the watch can end it early.
    let wrapper = fx.root.join("git-wrapper");
    put(
        &wrapper,
        script(
            "for a in \"$@\"; do\n\
             \x20 if [ \"$a\" = fetch ]; then head -c 65536 /dev/zero > filler; sleep 30; fi\n\
             done\n\
             exec /usr/bin/git \"$@\"\n",
        )
        .as_bytes(),
        0o755,
    );
    fx.cfg.git = wrapper;
    let mut limits = exec::SourceLimits::with_fetch_timeout(Duration::from_secs(60));
    // Room for an empty repository, and not for the pack.
    limits.repo_bytes = 32 * 1024;
    let started = Instant::now();
    assert_eq!(
        fetched(&fx, &remote, "large", &users, &limits),
        Err("source_too_large".to_string())
    );
    let took = started.elapsed();
    assert!(took < Duration::from_secs(10), "not the watch: {took:?}");
    assert!(!fx.root.join("large/fetch").exists());
}

#[test]
#[ignore = "needs root on Linux with bwrap, git, and the test users"]
fn giving_a_directory_away_never_follows_a_planted_link() {
    let users = require();
    let (_tmp, root) = scratch_root("give");
    let outside = root.join("outside");
    make_dir(&outside.join("d"), 0o700);
    put(&outside.join("f"), b"x", 0o600);
    put(&outside.join("d/inner"), b"x", 0o600);
    let top = root.join("top");
    make_dir(&top.join("a/b"), 0o700);
    put(&top.join("a/b/file"), b"x", 0o600);
    let levels = [top.clone(), top.join("a"), top.join("a/b")];
    for level in &levels {
        std::os::unix::fs::symlink(outside.join("f"), level.join("to-file")).unwrap();
        std::os::unix::fs::symlink(outside.join("d"), level.join("to-dir")).unwrap();
    }
    let owner = (users.recipe.uid, users.recipe.gid);
    let ids = |p: &Path| {
        let (uid, gid, _) = owned_by(p);
        (uid, gid)
    };
    exec::give(&top, Some(owner)).unwrap();
    for level in &levels {
        assert_eq!(ids(level), owner);
        assert_eq!(ids(&level.join("to-file")), owner);
        assert_eq!(ids(&level.join("to-dir")), owner);
    }
    assert_eq!(ids(&top.join("a/b/file")), owner);
    for path in ["", "f", "d", "d/inner"] {
        assert_eq!(
            ids(&outside.join(path)),
            (0, 0),
            "{path} was reached through a link"
        );
    }
}

// ---------------------------------------------------------------------
// Signals, with the real binary. It never turns the sandbox off.

/// A `shoephone-runner run` process and what it has written to standard
/// error. Killed when dropped.
struct Binary {
    child: Child,
    said: Arc<Mutex<String>>,
}

impl Binary {
    fn start(config: &Path) -> Binary {
        Binary::start_from(Path::new(env!("CARGO_BIN_EXE_shoephone-runner")), config)
    }

    fn start_from(program: &Path, config: &Path) -> Binary {
        let mut child = Command::new(program)
            .env("SHOEPHONE_RUNNER_ALLOW_TEST_HOOKS", "1")
            .args(["--config".as_ref(), config.as_os_str()])
            .arg("run")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let said = Arc::new(Mutex::new(String::new()));
        let (stderr, into) = (child.stderr.take().unwrap(), said.clone());
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                let mut said = into.lock().unwrap();
                said.push_str(&line);
                said.push('\n');
            }
        });
        Binary { child, said }
    }

    fn said(&self) -> String {
        self.said.lock().unwrap().clone()
    }

    async fn terminate_and_hear(&self, line: &str) {
        // SAFETY: kill with a child's own process id and a valid signal.
        let rc = unsafe { libc::kill(self.child.id() as libc::pid_t, libc::SIGTERM) };
        assert_eq!(rc, 0);
        wait_for(line, Duration::from_secs(10), || self.said().contains(line)).await;
    }

    async fn ended(&mut self, limit: Duration) -> Option<i32> {
        let mut status = None;
        wait_for("the runner to exit", limit, || {
            status = self.child.try_wait().unwrap();
            status.is_some()
        })
        .await;
        status.and_then(|s| s.code())
    }
}

impl Drop for Binary {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A recipe that says it has started and then sleeps `seconds`, a runner
/// configuration file for the real binary, that binary running, and the job
/// approved and started.
async fn sleeping_under_the_binary(name: &str, seconds: &str) -> (Fx, PathBuf, Binary, u64) {
    let users = require();
    let fx = Fx::new(name, &users, |root| {
        let body = format!(": > started\nsleep {seconds}\necho done=yes >&3\n");
        let tool = install_tool(root, "tool", &body);
        vec![(
            "slow",
            recipe_text(&tool, &users.recipe, &[], &["done"], ""),
        )]
    })
    .await;
    let quoted = |p: &Path| format!("{:?}", p.display().to_string());
    let approver = &fx.cfg.approvers["phone"];
    let tool = fx.root.join("tool");
    let table = recipe_text(&tool, &users.recipe, &[], &["done"], "")
        .replace("\n[env]", "\n[recipes.slow.env]")
        .replace("[result]", "[recipes.slow.result]");
    let text = format!(
        "name = \"r1\"\ndaemon = {:?}\nkey = {}\nstate_dir = {}\nlog_dir = {}\n\
         terraform = \"/usr/bin/false\"\nplugin_dir = {}\nbwrap = \"/usr/bin/bwrap\"\n\
         review_user = {:?}\nterraform_user = {:?}\nsecret_command = [\"/usr/bin/false\"]\n\
         [approval]\nrp_id = \"localhost\"\norigins = [\"http://localhost\"]\n\
         [approvers.phone]\ncredential_id = {:?}\npublic_key = {:?}\n\
         [recipes.slow]\n{table}",
        fx.base,
        quoted(&fx.cfg.key),
        quoted(&fx.cfg.state_dir),
        quoted(&fx.cfg.log_dir),
        quoted(&fx.cfg.plugin_dir),
        users.review.name,
        users.terraform.name,
        approver.credential_id,
        approver.public_key,
    );
    let config = fx.root.join("runner.toml");
    put(&config, text.as_bytes(), 0o600);
    RunnerConfig::from_file(&config).unwrap();
    let binary = Binary::start(&config);
    let mut listed = false;
    for _ in 0..200 {
        listed = fx.get("/api/recipes").await["recipes"][0]["name"] == "slow";
        if listed {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(listed, "no catalog: {}", binary.said());
    let id = fx.filed("slow").await;
    let mut state = Value::Null;
    for _ in 0..300 {
        state = fx.status(id).await;
        if state["state"] == "waiting" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(state["state"], "waiting", "{state}: {}", binary.said());
    fx.approve(id).await;
    let started = fx.job_dir(id).join("started");
    wait_for("the command to start", Duration::from_secs(20), || {
        started.exists()
    })
    .await;
    (fx, config, binary, id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root on Linux with bwrap, git, and the test users"]
async fn a_first_signal_waits_for_the_running_sandboxed_recipe() {
    let (fx, _, mut binary, id) = sleeping_under_the_binary("first-signal", "8").await;
    binary.terminate_and_hear("stopping on a signal").await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(binary.child.try_wait().unwrap().is_none(), "it waits");
    assert!(
        binary.said().contains("waiting for 1 running"),
        "{}",
        binary.said()
    );
    let code = binary.ended(Duration::from_secs(30)).await;
    assert_eq!(code, Some(0), "{}", binary.said());
    assert_eq!(fx.ran("slow", id).await["done"], "yes");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root on Linux with bwrap, git, and the test users"]
async fn a_second_signal_exits_at_once_and_the_next_start_reports_outcome_unknown() {
    // A sleep no other test starts.
    const LONG: &str = "297";
    let (fx, config, mut binary, id) = sleeping_under_the_binary("second-signal", LONG).await;
    binary.terminate_and_hear("stopping on a signal").await;
    // Words only the second handler writes: the first message also says
    // "a second signal".
    binary
        .terminate_and_hear("a second signal: exiting now")
        .await;
    let code = binary.ended(Duration::from_secs(10)).await;
    assert_eq!(code, Some(128 + libc::SIGTERM), "{}", binary.said());
    assert_ne!(fx.status(id).await["state"], "done");
    wait_for(
        "the sandboxed command to die with the runner",
        Duration::from_secs(5),
        || processes_running(&["sleep", LONG]).is_empty(),
    )
    .await;
    let again = Binary::start(&config);
    let mut st = Value::Null;
    for _ in 0..200 {
        st = fx.status(id).await;
        if st["state"] == "done" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(st["result"], "outcome_unknown", "{st}: {}", again.said());
}

// ---------------------------------------------------------------------
// Signals during a Terraform step, on a runner with no recipe

/// A script that takes Terraform's place. In subcommand `hold` it makes the
/// file `holding` in the job directory, waits for a file `release` there,
/// and then makes `finished`.
fn stand_in_terraform(root: &Path, hold: &str) -> PathBuf {
    let body = format!(
        "sub= out=\n\
         for a in \"$@\"; do\n\
         \x20 case \"$a\" in\n\
         \x20   -out=*) out=${{a#-out=}} ;;\n\
         \x20   init|plan|show|apply) sub=$a ;;\n\
         \x20 esac\n\
         done\n\
         echo \"stand-in: $sub\" >&2\n\
         if [ \"$sub\" = {hold} ]; then\n\
         \x20 : > holding\n\
         \x20 while [ ! -e release ]; do sleep 0.1; done\n\
         \x20 : > finished\n\
         fi\n\
         case \"$sub\" in\n\
         \x20 plan) echo plan > \"$out\" ;;\n\
         \x20 show) echo '{{\"resource_changes\":[{{\"address\":\"null_resource.c\",\"change\":{{\"actions\":[\"create\"]}}}}]}}' ;;\n\
         \x20 apply) echo '{{\"type\":\"apply_complete\"}}' ;;\n\
         esac\n"
    );
    install_tool(root, "terraform", &body)
}

/// A gzip tar of a small module with a schema and no variables.
fn module_archive() -> String {
    let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut tar = tar::Builder::new(gz);
    for (path, text) in [
        (
            "infra/main.tf",
            "variable \"region\" {}\nresource \"null_resource\" \"c\" {}\n",
        ),
        (
            "infra/shoephone-schema.toml",
            "[variables.region]\ntype = \"string\"\npattern = \"[a-z]+\"\n",
        ),
    ] {
        let mut h = tar::Header::new_gnu();
        h.set_size(text.len() as u64);
        h.set_mode(0o644);
        h.set_entry_type(tar::EntryType::Regular);
        h.set_cksum();
        tar.append_data(&mut h, path, text.as_bytes()).unwrap();
    }
    STANDARD.encode(tar.into_inner().unwrap().finish().unwrap())
}

/// A runner with one Terraform project and no recipe, under the real
/// binary, whose apply job is being held in Terraform subcommand `hold`.
struct HeldTerraform {
    fx: Fx,
    program: PathBuf,
    config: PathBuf,
    binary: Binary,
    id: u64,
}

impl HeldTerraform {
    async fn start(name: &str, hold: &str) -> HeldTerraform {
        HeldTerraform::start_with(name, hold, false).await
    }

    /// `checked`: with `[approval] terraform = "required"`, the device listed.
    async fn start_with(name: &str, hold: &str, checked: bool) -> HeldTerraform {
        let users = require();
        let fx = Fx::with_projects(name, &users, &[("web", "r1")], |_| Vec::new()).await;
        let terraform = stand_in_terraform(&fx.root, hold);
        make_dir(&fx.cfg.plugin_dir, 0o755);
        // The runner starts itself again as the review user, who may not be
        // able to reach the build directory.
        let program = fx.root.join("shoephone-runner");
        std::fs::copy(env!("CARGO_BIN_EXE_shoephone-runner"), &program).unwrap();
        set_mode(&program, 0o755);
        let quoted = |p: &Path| format!("{:?}", p.display().to_string());
        let text = format!(
            "name = \"r1\"\ndaemon = {:?}\nkey = {}\nstate_dir = {}\nlog_dir = {}\n\
             terraform = {}\nplugin_dir = {}\nbwrap = \"/usr/bin/bwrap\"\n\
             review_user = {:?}\nterraform_user = {:?}\nsecret_command = [\"/usr/bin/false\"]\n\
             terraform_timeout_minutes = 1\n\
             [projects.web]\npath = \"infra\"\nterraform_version = \"1.9.8\"\n\
             schema_file = \"shoephone-schema.toml\"\n",
            fx.base,
            quoted(&fx.cfg.key),
            quoted(&fx.cfg.state_dir),
            quoted(&fx.cfg.log_dir),
            quoted(&terraform),
            quoted(&fx.cfg.plugin_dir),
            users.review.name,
            users.terraform.name,
        );
        let approval = if checked {
            let approver = &fx.cfg.approvers["phone"];
            format!(
                "[approval]\nrp_id = \"localhost\"\norigins = [\"http://localhost\"]\n\
                 terraform = \"required\"\n\
                 [approvers.phone]\ncredential_id = {:?}\npublic_key = {:?}\n",
                approver.credential_id, approver.public_key
            )
        } else {
            String::new()
        };
        let config = fx.root.join("runner.toml");
        put(&config, (text + &approval).as_bytes(), 0o600);
        assert!(RunnerConfig::from_file(&config).unwrap().recipes.is_empty());
        let binary = Binary::start_from(&program, &config);
        let mut held = HeldTerraform {
            fx,
            program,
            config,
            binary,
            id: 0,
        };

        let client = Client::new(&held.fx.base);
        let trust = TrustBody {
            project: "web".into(),
            archive: module_archive(),
            reason: "Linux signal test".into(),
            requester: "test".into(),
            context: None,
        };
        let trust = blocking(move || client.trust(&trust)).await.unwrap().id;
        held.until(trust, "state", "waiting").await;
        held.fx.approve(trust).await;
        held.until(trust, "result", "trusted").await;

        let client = Client::new(&held.fx.base);
        let apply = ApplyBody {
            project: "web".into(),
            manifest: r#"{"region":"west"}"#.into(),
            allow_destroy: false,
            reason: "Linux signal test".into(),
            requester: "test".into(),
            context: None,
        };
        held.id = blocking(move || client.apply(&apply)).await.unwrap().id;
        if hold == "apply" {
            held.until(held.id, "state", "waiting").await;
            held.fx.approve(held.id).await;
        }
        let holding = held.file("holding");
        wait_for("Terraform to be held", Duration::from_secs(20), || {
            holding.exists()
        })
        .await;
        held
    }

    fn file(&self, name: &str) -> PathBuf {
        self.fx.job_dir(self.id).join(name)
    }

    /// Waits until job `id`'s status has `value` at `field`.
    async fn until(&self, id: u64, field: &str, value: &str) -> Value {
        let mut st = Value::Null;
        for _ in 0..200 {
            st = self.fx.status(id).await;
            if st[field] == value {
                return st;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!(
            "job {id} never had {field} {value:?}: {st}\n{}",
            self.binary.said()
        );
    }
}

/// A trust and an apply, each acted on only after the runner checked the
/// approval itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root on Linux with bwrap, git, and the test users"]
async fn terraform_runs_under_a_required_approval_check() {
    let mut held = HeldTerraform::start_with("tf-checked", "apply", true).await;
    put(&held.file("release"), b"", 0o644);
    held.until(held.id, "result", "applied").await;
    let trusted = held.fx.cfg.state_dir.join("projects/web/trusted.json");
    let trusted = std::fs::read_to_string(trusted).unwrap();
    assert!(trusted.contains("\"verified\":true"), "{trusted}");
    held.binary.terminate_and_hear("told to stop").await;
    let code = held.binary.ended(Duration::from_secs(20)).await;
    assert_eq!(code, Some(0), "{}", held.binary.said());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root on Linux with bwrap, git, and the test users"]
async fn a_stop_waits_for_the_apply_in_progress_on_a_runner_with_no_recipe() {
    let mut held = HeldTerraform::start("tf-first", "apply").await;
    // Said while the apply is still running, not after it.
    held.binary.terminate_and_hear("told to stop").await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(held.binary.child.try_wait().unwrap().is_none(), "it waits");
    assert!(!held.file("finished").exists());
    put(&held.file("release"), b"", 0o644);
    let code = held.binary.ended(Duration::from_secs(20)).await;
    assert_eq!(code, Some(0), "{}", held.binary.said());
    // Delivered by the process that was stopped: no other has started.
    let st = held.fx.status(held.id).await;
    assert_eq!(st["result"], "applied", "{st}: {}", held.binary.said());
    held.fx.assert_no_job_dirs();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root on Linux with bwrap, git, and the test users"]
async fn a_second_signal_cuts_an_apply_off_and_the_next_start_reports_outcome_unknown() {
    let mut held = HeldTerraform::start("tf-second", "apply").await;
    held.binary.terminate_and_hear("told to stop").await;
    held.binary
        .terminate_and_hear("a second signal: exiting now")
        .await;
    let code = held.binary.ended(Duration::from_secs(10)).await;
    assert_eq!(code, Some(128 + libc::SIGTERM), "{}", held.binary.said());
    // Terraform died with the runner: released, it does not go on.
    put(&held.file("release"), b"", 0o644);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!held.file("finished").exists());
    assert_ne!(held.fx.status(held.id).await["state"], "done");
    held.binary = Binary::start_from(&held.program, &held.config);
    held.until(held.id, "result", "outcome_unknown").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root on Linux with bwrap, git, and the test users"]
async fn a_stop_during_init_refuses_the_job_and_runs_no_plan() {
    let log = stopped_while_planning("init").await;
    assert!(log.contains("stand-in: init"), "{log}");
    assert!(!log.contains("stand-in: plan"), "{log}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root on Linux with bwrap, git, and the test users"]
async fn a_stop_during_the_last_planning_command_asks_nobody() {
    let log = stopped_while_planning("show").await;
    assert!(log.contains("stand-in: show"), "{log}");
}

/// Stops a runner whose job is held in Terraform subcommand `hold`, before
/// anyone was asked: the job must be refused, with nothing left behind.
/// Returns the job's log.
async fn stopped_while_planning(hold: &str) -> String {
    let mut held = HeldTerraform::start(&format!("tf-{hold}"), hold).await;
    held.binary.terminate_and_hear("told to stop").await;
    put(&held.file("release"), b"", 0o644);
    let code = held.binary.ended(Duration::from_secs(20)).await;
    assert_eq!(code, Some(0), "{}", held.binary.said());
    let st = held.fx.status(held.id).await;
    assert_eq!(st["result"], "plan_failed", "{st}");
    assert_eq!(st["failure"]["category"], "runner_stopping", "{st}");
    held.fx.assert_no_job_dirs();
    held.fx.log("web", held.id)
}
