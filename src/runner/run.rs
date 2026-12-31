// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! `shoephone-runner run`: the poll loop that ties the runner together.
//!
//! A trust and an apply are done on the loop's own thread, one at a time. A
//! claimed recipe runs on a worker thread of its own while the loop goes on
//! polling (see "Several recipes at once" below). A **trust** job is unpacked into a fresh job
//! directory owned by `review_user` and reviewed there by the
//! credential-free review worker. Root then repeats the review on its own
//! unpack of the archive and refuses `review_inconsistent` unless every
//! digest and count agrees, so a lying worker cannot change what the
//! approver signs; the worker's output stays the source of the display text,
//! while the warnings shown to the approver come from root's own review. On
//! approval root unpacks and reviews the archive once more, against the
//! trusted tree as it is then, and installs only the execution input as
//! `trusted/`.
//!
//! **Accepted deviation from the design** (Ruling 31): the spec has the
//! resolver never parse repository content. Here the root process does
//! parse it: the tar archive, the HCL scan for local modules, and the text
//! diff. Without that, a compromised worker could forge the diff the
//! operator reads. The parsers are memory-safe Rust, bounded by
//! [`Limits`].
//!
//! An **apply** job is checked against the local trusted revision and the
//! daemon's record of it, validated against the trusted schema, planned in
//! a copy of `trusted/` (never the agent's tree), and submitted with the
//! scope and display built from one plan summary; on approval it is
//! claimed, its pinned context re-checked, and applied.
//!
//! A **recipe** job (one named command from this runner's configuration)
//! takes the same steps through the same loop: its parameters are checked
//! and its argument list rendered, the scope and what the approver reads are
//! submitted, and on approval it is claimed, the claimed scope and the
//! recipe's definition as it is then are checked against what was submitted,
//! and only then are its secrets resolved and its command run. Only the
//! exit status, the run time and the declared result fields are reported.
//! At start, and whenever the daemon asks, the runner uploads its catalog:
//! what it can run, with no secret. With no `[recipes]` table none of this
//! happens, nothing new is sent and no thread is started.
//!
//! A recipe with a **source** (a git remote and a branch) is fetched on the
//! polling thread when its request is planned, after its parameters have
//! been checked and before its scope is built: the branch head is fetched
//! into a repository of that job's own by the unprivileged review user, the
//! commit's tree is exported by the root process into the job directory,
//! and the digest of what was exported is the scope's `tree`. The loop does
//! nothing else meanwhile, as during a Terraform plan; the fetch has its
//! own time limit (see [`exec::SourceLimits`]). A fetch or an export that
//! fails ends the job `refused` before anyone is asked. After the claim the
//! worker hashes the tree again and runs the command in it. Nothing is
//! fetched at claim, and nothing a fetch wrote outlives the job.
//!
//! # Several recipes at once
//!
//! Everything up to and including the claim is done by the polling thread:
//! the poll, the parameter check, the nonce record's `submit`, the submit,
//! the journal's `claim` and the claim itself. Then the job is handed, whole,
//! to a worker thread ([`Runner::start_recipe`]), which verifies the
//! approval, spends the nonce, checks the definition, resolves the secrets,
//! journals the start and runs the command. The worker talks to nobody: it
//! returns its outcome through its thread handle, and the polling thread
//! picks that up at the start of its next pass ([`Runner::collect`]),
//! journals the result and sends it. Only the polling thread talks to the
//! daemon. A worker that panics is that job's failure and nothing else's.
//!
//! The runner keeps its own limits whatever the daemon hands it: at most
//! `max_running_recipes` workers (default 4), and never two for
//! one recipe unless that recipe is `parallel`. An approval over a limit is
//! left unclaimed and claimed on a later pass, when a worker has ended.
//!
//! The loop makes no assumption about what a poll answers. Every job this
//! runner has submitted is kept until the daemon says it is over, whatever
//! else is handed out meanwhile, and a recipe approval that had to wait is
//! claimed when there is room whether or not the daemon hands it out again.
//!
//! What is shared between threads: the configuration, the recipes and the
//! approver keys, none of which changes after start; one job's own state
//! directory and job directory, which have one writer at a time; the log
//! directory, whose creation takes turns; and descriptor 3, held open by
//! the process from the start. The evidence file for the milestone that
//! added the workers lists each with what protects it.
//!
//! Every claim and every result is journaled before it is sent, and a
//! result the daemon has not acknowledged is re-sent, before any new work,
//! until it is delivered or refused for good (see [`Journal`]).
//!
//! Job directories live in `state_dir/jobs/<id>/` and are removed when the
//! job ends, whichever way it ends; the root-only plan copy goes with them.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};
use ssh_key::PrivateKey;

use crate::api::{
    ApplyScopeWire, ApprovalWire, CatalogBody, ClaimReply, CountsWire, DisplayWire, FailureView,
    FinishBody, JobScopeWire, MAX_CATALOG_RECIPES, MAX_RUN_FIELDS, MAX_RUN_VALUE_CHARS,
    MAX_WARNINGS, RecipeDisplay, RecipeScopeWire, RefuseBody, RunView, RunnerJob, SourceDisplay,
    SubmitBody, TrustScopeWire, WarningView,
};
use crate::client::Error;
use crate::exit::Status;
use crate::job::Failure;
use crate::runner::POLICY_VERSION;
use crate::runner::approval::{Approvers, Signed, Unverified};
use crate::runner::client::RunnerClient;
use crate::runner::config::{ProjectConfig, RunnerConfig};
use crate::runner::exec;
use crate::runner::journal::{
    Journal, NonceRecord, SpendError, Unfinished, UsedPlans, forget_recipe_job, recipe_job_ids,
};
use crate::runner::recipe::{Recipe, args_digest, fresh_runner_nonce, parse_params};
use crate::runner::review::{self, Modes, Review, Warning};
use crate::runner::schema;
use crate::runner::signal;
use crate::runner::state::{Applied, AppliedStatus, ProjectPaths, Trusted, write_atomic};
use crate::runner::tree::{self, Limits, Tree};
use crate::scope::{Action, RecipeScope, TrustScope};
use crate::store::sha256_hex;
use crate::text::readable;

/// Where the back-off after an error starts from, and the wait between
/// tries to start. How often the loop polls when all is well is
/// `poll_seconds`.
const RETRY_INTERVAL: Duration = Duration::from_secs(2);
/// The longest wait between polls after repeated errors.
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// How long a transient failure fetching an archive or sending a refusal
/// is retried within one job.
const RETRY_WINDOW: Duration = Duration::from_secs(60);
/// Largest `review.json` the runner reads back from the worker.
const MAX_REVIEW_BYTES: u64 = 64 * 1024 * 1024;
/// How many submitted jobs the runner keeps waiting for a verdict or a
/// claim. A daemon that keeps its own rules has one job awaiting a verdict and at most its
/// own running limit approved, so this is far above anything real; it
/// bounds what a daemon that keeps handing out work can make the runner
/// hold (a trust job's archive is held in memory).
const MAX_PENDING: usize = 16;
/// How often the loop looks up from a wait for a signal or a finished
/// worker, on a runner that has recipes.
const WATCH_INTERVAL: Duration = Duration::from_millis(100);

fn failure(category: &str) -> Failure {
    Failure {
        category: category.to_string(),
        addresses: Vec::new(),
        detail: None,
        errors: Vec::new(),
    }
}

fn view(f: &Failure) -> FailureView {
    FailureView {
        category: f.category.clone(),
        addresses: f.addresses.clone(),
        detail: f.detail.clone(),
        errors: f.errors.clone(),
    }
}

/// Why planning a job stopped short of a submit.
enum Stop {
    /// End the job with `refuse`: `result` is `refused` (policy, bad input)
    /// or `plan_failed` (the runner or Terraform could not plan it).
    Refuse(&'static str, Failure),
    /// The daemon ended the job while it was being planned (a kill, or the
    /// planning timeout): clean up and tell it nothing.
    Cancelled,
}

fn refused(category: &str) -> Stop {
    Stop::Refuse("refused", failure(category))
}

fn refused_with(f: Failure) -> Stop {
    Stop::Refuse("refused", f)
}

fn plan_failed(f: Failure) -> Stop {
    Stop::Refuse("plan_failed", f)
}

/// Why `startup` did not finish.
#[derive(Debug)]
pub enum StartupError {
    /// Something only the operator can fix, such as an unreadable journal.
    Fatal(String),
    /// The daemon could not be told about an earlier result yet.
    Retry(String),
}

impl fmt::Display for StartupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StartupError::Fatal(e) | StartupError::Retry(e) => f.write_str(e),
        }
    }
}

/// What a submitted job is waiting with, until it is claimed or ends.
#[derive(Debug)]
enum Work {
    Trust {
        /// The archive as fetched, unpacked again by root on approval.
        archive: Vec<u8>,
    },
    Apply {
        plan: PathBuf,
        plan_sha: String,
        context: String,
        canonical: String,
    },
    Recipe {
        /// The rendered argument list the approver was shown, whose digest
        /// is in the submitted scope.
        args: Vec<String>,
        /// The recipe's pinned context at submit (see
        /// [`exec::recipe_context_digest`]).
        context: String,
    },
}

impl Work {
    fn kind(&self) -> &'static str {
        match self {
            Work::Trust { .. } => "trust",
            Work::Apply { .. } => "apply",
            Work::Recipe { .. } => "recipe",
        }
    }
}

/// The job this runner submitted and is waiting on.
#[derive(Debug)]
struct Pending {
    id: u64,
    project: String,
    job_dir: PathBuf,
    /// Exactly what was submitted; the claim must hand back the same.
    scope: JobScopeWire,
    work: Work,
    /// When the scope was handed to the daemon, on this runner's own
    /// monotonic clock and on its wall clock. Read only for a recipe job,
    /// whose approval is refused when it arrives too long after this by
    /// either clock. Two clocks because the monotonic one may not advance
    /// while the machine is suspended, and the wall clock can be stepped.
    submitted: Instant,
    submitted_wall: SystemTime,
    /// The daemon has said this job is approved and the runner has not
    /// claimed it yet, because a limit on running recipes was in the way.
    /// Set only for a recipe job; it is claimed on a later pass, when there
    /// is room, without waiting to be handed it again.
    approved: bool,
}

/// Which journal holds a job's record until the daemon has its result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Record {
    /// A trust's or an apply's: the project's one `journal.json`.
    Project,
    /// A recipe job's own, in `recipes/<name>/jobs/<job>/`, removed with
    /// that directory when the job is over.
    RecipeJob,
    /// The one journal per recipe, in `recipes/<name>/`, that a runner from
    /// before several recipes ran at once kept. Read at startup only, so a
    /// claim such a runner left open is still reported; never written for a
    /// new job.
    RecipeLegacy,
}

impl Record {
    /// Where the record of job `id` of `name` (a project or a recipe) is.
    fn paths(self, state_dir: &Path, name: &str, id: u64) -> Result<ProjectPaths, String> {
        match self {
            Record::Project => ProjectPaths::new(state_dir, name),
            Record::RecipeJob => ProjectPaths::for_recipe_job(state_dir, name, id),
            Record::RecipeLegacy => ProjectPaths::for_recipe(state_dir, name),
        }
    }
}

/// A claimed recipe on its worker thread.
struct Running {
    id: u64,
    /// The recipe's name.
    recipe: String,
    /// The worker. It returns how the run ended; `Err` from its join means
    /// it panicked.
    handle: JoinHandle<Result<exec::RecipeRun, Failure>>,
}

/// A result journaled and not yet acknowledged by the daemon.
#[derive(Debug)]
struct Unreported {
    project: String,
    body: FinishBody,
    /// A trust installed locally that stands or falls with this result.
    install: bool,
    /// Whether the journal already holds this result. Nothing is sent
    /// until it does.
    journaled: bool,
    /// Which journal holds this result. For a recipe job's, `project` is
    /// the recipe's name.
    record: Record,
}

/// How a `finish` went.
enum Sent {
    Delivered,
    Refused,
    Transient(String),
}

/// `review.json`, as the review worker writes it.
#[derive(Debug, Deserialize)]
struct ReviewFile {
    scope: Option<TrustScopeWire>,
    diff: Option<String>,
    verify_command: Option<String>,
    #[serde(default)]
    warnings: Vec<Warning>,
    failure: Option<FailureView>,
}

/// `install.json`: written before a trust replaces `trusted/`, removed once
/// the daemon has recorded it or the old trust is back.
#[derive(Debug, Serialize, Deserialize)]
struct InstallMarker {
    had_old: bool,
}

/// The warnings to show: duplicates collapsed, sorted by file and line, and
/// cut to the daemon's limit. Advisory warnings must never block a trust, so
/// the surplus is counted, not sent.
fn display_warnings(warnings: &[Warning]) -> (Vec<WarningView>, u32) {
    let mut views: Vec<WarningView> = warnings.iter().map(Warning::view).collect();
    views.sort_by(|a, b| {
        (&a.file, a.line, &a.kind, &a.variable, &a.into).cmp(&(
            &b.file,
            b.line,
            &b.kind,
            &b.variable,
            &b.into,
        ))
    });
    views.dedup();
    let omitted = views.len().saturating_sub(MAX_WARNINGS);
    views.truncate(MAX_WARNINGS);
    (views, u32::try_from(omitted).unwrap_or(u32::MAX))
}

/// The poll loop's state. [`run`] drives it; the tests drive
/// [`Runner::step`] directly.
pub struct Runner {
    /// Shared with the workers, like `recipes` and `approvers`; none of the
    /// three changes after [`Runner::new`].
    cfg: Arc<RunnerConfig>,
    client: RunnerClient,
    /// The jobs this runner has submitted and not yet claimed or seen end,
    /// by job id. With a daemon that keeps its own rules that is one job awaiting its
    /// verdict, plus any recipe approvals waiting for room to run.
    pending: BTreeMap<u64, Pending>,
    unreported: Vec<Unreported>,
    /// The checked recipes of `cfg.recipes`. Empty for a runner with no
    /// `[recipes]` table, which then does nothing it did not do before.
    recipes: Arc<BTreeMap<String, Recipe>>,
    /// The devices whose approval of a recipe this runner accepts, from the
    /// `[approval]` and `[approvers]` tables. Read only for a recipe job.
    approvers: Arc<Approvers>,
    /// The recipes running now, each on its own worker thread. Touched only
    /// by the polling thread. Always empty on a runner with no recipes.
    running: Vec<Running>,
    /// The catalog should be uploaded at the next chance: at start, when
    /// the daemon asks, or after an upload that could not be sent.
    catalog_due: bool,
    /// The daemon refused the catalog for good; it is not offered again
    /// until the runner restarts.
    catalog_refused: bool,
    /// Recipe approvals this process had no arguments for, whose claim was
    /// journaled and sent and whose answer never came: the recipe's name
    /// and the job. Each is settled on a later pass (see
    /// [`Runner::settle_orphans`]).
    unsettled: Vec<(String, u64)>,
    /// For integration tests only: what to add to every pending job's age
    /// on each clock, as if its scope had been submitted that much earlier.
    /// It can only make an approval older.
    #[cfg(any(test, feature = "test-hooks"))]
    test_clocks: TestClocks,
    /// For integration tests only: where the next worker panics.
    #[cfg(any(test, feature = "test-hooks"))]
    test_panic: Option<TestPanic>,
}

/// For integration tests only: where a worker thread is made to panic.
/// Exists only with `test-hooks`.
#[cfg(any(test, feature = "test-hooks"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestPanic {
    /// Before anything of the job's is checked or started.
    BeforeStart,
    /// After the start is journaled, where the command would run.
    AfterStart,
}

/// What a worker thread needs to run one claimed recipe: the runner's
/// configuration, its recipes and its approver keys. Nothing in it changes
/// after the runner starts, so the polling thread and every worker read it
/// without a lock. A worker has no client: it cannot talk to the daemon.
#[derive(Clone)]
struct RecipeCtx {
    cfg: Arc<RunnerConfig>,
    recipes: Arc<BTreeMap<String, Recipe>>,
    approvers: Arc<Approvers>,
    #[cfg(any(test, feature = "test-hooks"))]
    test_clocks: TestClocks,
    #[cfg(any(test, feature = "test-hooks"))]
    test_panic: Option<TestPanic>,
}

/// For integration tests only: how the two clocks a pending job's age is
/// read from are made to look. Exists only with `test-hooks`.
#[cfg(any(test, feature = "test-hooks"))]
#[derive(Debug, Clone, Copy, Default)]
pub struct TestClocks {
    /// Added to the age by the monotonic clock.
    pub monotonic: Duration,
    /// The wall clock reads this much later than it really does.
    pub wall: Duration,
    /// The wall clock reads this much earlier than it really does: it was
    /// stepped back.
    pub wall_back: Duration,
}

impl fmt::Debug for Runner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Runner")
            .field("name", &self.cfg.name)
            .field("pending", &self.pending.keys().collect::<Vec<_>>())
            .field("running", &self.running.len())
            .field("unreported", &self.unreported.len())
            .finish_non_exhaustive()
    }
}

/// Reads a regular file without following a symlink, at most `limit`
/// bytes. For files a worker user could have replaced.
fn read_nofollow(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !f.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut bytes = Vec::new();
    f.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::other("file too large"));
    }
    Ok(bytes)
}

/// Removes a file or a whole directory tree, without following a symlink.
fn remove_path(path: &Path) {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => {
            let _ = fs::remove_dir_all(path);
        }
        Ok(_) => {
            let _ = fs::remove_file(path);
        }
        Err(_) => {}
    }
}

/// A fresh, empty 0700 directory at `path`, replacing whatever was there.
fn fresh_dir(path: &Path) -> io::Result<()> {
    remove_path(path);
    if let Some(parent) = path.parent() {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    DirBuilder::new().mode(0o700).create(path)
}

/// `rel` (a validated relative path) under `base`.
fn under(base: &Path, rel: &str) -> PathBuf {
    rel.split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .fold(base.to_path_buf(), |p, c| p.join(c))
}

fn modes_of(tree: &Tree) -> Modes {
    tree.files
        .iter()
        .map(|(k, f)| (k.clone(), f.mode))
        .collect()
}

fn load_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>, String> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| format!("{} is unreadable", path.display())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn save_json<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    let bytes = serde_json::to_vec(value).map_err(io::Error::other)?;
    write_atomic(path, &bytes)
}

/// True for a daemon answer that retrying will not change. A stale
/// signature is not: the retry is signed afresh.
fn is_permanent(e: &Error) -> bool {
    match e {
        Error::Daemon { http: 401, reply } if reply.code == "stale_signature" => false,
        Error::Daemon { http, .. } => *http < 500,
        _ => false,
    }
}

/// True when the root process's own review agrees with the worker's scope
/// in every signed field.
fn same_trust_scope(worker: &TrustScopeWire, root: &TrustScope) -> bool {
    worker.project == root.project
        && worker.baseline == root.baseline
        && worker.candidate == root.candidate
        && worker.diff == root.diff
        && worker.schema == root.schema
        && worker.policy_version == root.policy_version
        && worker.files_changed == root.files_changed
        && worker.lines_added == root.lines_added
        && worker.lines_removed == root.lines_removed
        && worker.schema_changed == root.schema_changed
}

fn same_scope(a: &JobScopeWire, b: &JobScopeWire) -> bool {
    match (serde_json::to_value(a), serde_json::to_value(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Where a job's journal and state live: a project's directory, or a
/// recipe's own.
fn state_paths(state_dir: &Path, recipe: bool, name: &str) -> Result<ProjectPaths, String> {
    if recipe {
        ProjectPaths::for_recipe(state_dir, name)
    } else {
        ProjectPaths::new(state_dir, name)
    }
}

/// The record of the runner nonce submitted for job `id` of `recipe`.
fn nonce_record(state_dir: &Path, recipe: &str, id: u64) -> Result<NonceRecord, String> {
    ProjectPaths::for_recipe_job(state_dir, recipe, id).map(|p| NonceRecord::new(&p))
}

/// Why an approval was refused goes to the runner's log; the daemon is told
/// only `approval_unverified`.
fn unverified(id: u64, why: Unverified) -> Failure {
    eprintln!("shoephone-runner: job {id}: not run: {why}");
    failure("approval_unverified")
}

/// A fault of this runner's own storage, not of the approval.
fn unrecorded(id: u64, e: &dyn fmt::Display) -> Failure {
    eprintln!("shoephone-runner: job {id}: not run: approval record: {e}");
    failure("journal_unavailable")
}

/// Whether job `id`'s approval was marked used, for the first time.
fn spent(id: u64, marked: Result<(), SpendError>) -> Result<(), Failure> {
    match marked {
        Ok(()) => Ok(()),
        Err(SpendError::Refused(why)) => {
            eprintln!("shoephone-runner: approval record for job {id}: {why}");
            Err(unverified(id, Unverified::NonceSpent))
        }
        Err(e @ SpendError::Io(_)) => Err(unrecorded(id, &e)),
    }
}

/// What to report for a recipe job that a restart, or a worker that
/// panicked, left open in its journal: claimed with nothing started is a
/// failed run that ran nothing (`category` says why); a command that may
/// have started is an unknown outcome.
fn open_recipe_result(open: &Unfinished, category: &str) -> (&'static str, Option<Failure>) {
    match open {
        Unfinished::Applying { .. } => ("outcome_unknown", None),
        _ => ("recipe_failed", Some(failure(category))),
    }
}

/// True when `dir` holds `journal.json` and nothing else, bar a trust's
/// nonce record and the temporary file a write of either leaves behind. That
/// is everything the runner writes under `state_dir/projects/<name>/` before
/// anything is trusted or applied, or when it claims an approval for a name
/// it does not serve as a project. A project that was
/// ever trusted has at least `trusted/` and `trusted.json` beside its
/// journal, and one that was applied has `applied.json`. A directory that
/// cannot be listed is not taken for a journal-only one.
fn holds_only_a_journal(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    let mut journal = false;
    for entry in entries {
        let Ok(entry) = entry else {
            return false;
        };
        match entry.file_name().to_str() {
            Some("journal.json") => journal = true,
            Some("journal.json.tmp" | "nonce.json" | "nonce.json.tmp") => {}
            _ => return false,
        }
    }
    journal
}

/// What a look at the recipe job records on disk found (see
/// [`Runner::open_recipe_jobs`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenRecipeJobs {
    /// Records found open.
    pub open: usize,
    /// Something could not be read, so there may be more.
    pub unchecked: bool,
}

/// The line a stop logs about recipe job records left on disk, if it has
/// anything to say. Nothing only when every record could be read and none
/// is open.
fn open_records_warning(found: OpenRecipeJobs) -> Option<String> {
    let advice = "This version reports open records at its next start. Do not start an older \
                  runner on this state without looking at state_dir/recipes/ yourself: it would \
                  never report them.";
    match found {
        OpenRecipeJobs {
            open: 0,
            unchecked: false,
        } => None,
        OpenRecipeJobs {
            open,
            unchecked: false,
        } => Some(format!(
            "shoephone-runner: WARNING: {open} recipe job record(s) are still open under \
             state_dir/recipes/. {advice}"
        )),
        OpenRecipeJobs {
            open,
            unchecked: true,
        } => Some(format!(
            "shoephone-runner: WARNING: the recipe job records under state_dir/recipes/ could \
             not all be read, so whether any is still open could not be checked ({open} found \
             open in what could be read). {advice}"
        )),
    }
}

/// A failure cut down to its category. What a recipe job sends when nothing
/// was started after the claim: the daemon takes no addresses and no free
/// text there.
fn category_only(f: &Failure) -> Failure {
    failure(&f.category)
}

/// A refusal of a recipe request in the form the daemon takes: the category,
/// parameter names only (each a plain name, at most 32), and no detail.
/// The recipe module's refusals already have this form; anything else is
/// cut down to it here, so a refusal is never itself refused.
fn recipe_refusal(f: Failure) -> Failure {
    let names_only =
        f.addresses.len() <= 32 && f.addresses.iter().all(|a| schema::is_valid_name(a));
    Failure {
        category: f.category,
        addresses: if names_only { f.addresses } else { Vec::new() },
        detail: None,
        errors: Vec::new(),
    }
}

/// A recipe request that failed before a scope existed: `refused` when the
/// request itself was at fault (a parameter, a recipe this runner does not
/// have or cannot run), `plan_failed` when the runner could not prepare it.
fn recipe_stop(f: Failure) -> Stop {
    let f = recipe_refusal(f);
    let request =
        f.category.starts_with("param") || matches!(f.category.as_str(), "unknown_recipe");
    if request {
        refused_with(f)
    } else {
        plan_failed(f)
    }
}

/// What a recipe run reports: the exit status, the run time, and, for a run
/// that exited 0, its declared result fields. The fields were filtered by
/// the executor; they are held here once more to the daemon's limits (a
/// plain name, one readable line, the count), so a finish is never refused
/// over one.
fn run_view(run: &exec::RecipeRun) -> RunView {
    let fields = if run.success() {
        run.result
            .iter()
            .filter(|(name, value)| {
                schema::is_valid_name(name) && readable(value, MAX_RUN_VALUE_CHARS)
            })
            .take(MAX_RUN_FIELDS)
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect()
    } else {
        BTreeMap::new()
    };
    RunView {
        exit_status: run.exit_status,
        duration_ms: u64::try_from(run.duration.as_millis()).unwrap_or(u64::MAX),
        fields,
    }
}

/// What a claimed recipe job reports, from how its run ended: the finish
/// result, the failure and the run report. A run that never started (`Err`)
/// sends only its category and no report: the daemon takes no addresses and
/// no free text on a failed run, and would answer anything else with 400,
/// leaving the job claimed until it lapsed.
fn recipe_report(
    outcome: &Result<exec::RecipeRun, Failure>,
) -> (&'static str, Option<Failure>, Option<RunView>) {
    let (result, f) = exec::recipe_finish_result(outcome);
    match outcome {
        Ok(run) => (result, f, Some(run_view(run))),
        Err(_) => (result, f.as_ref().map(category_only), None),
    }
}

// ---------------------------------------------------------------------
// The trust install marker

fn marker_path(paths: &ProjectPaths) -> PathBuf {
    paths.dir().join("install.json")
}

fn prev_dir(paths: &ProjectPaths) -> PathBuf {
    paths.dir().join("trusted.prev")
}

fn prev_json(paths: &ProjectPaths) -> PathBuf {
    paths.dir().join("trusted.prev.json")
}

/// Keep the installed trust: drop the previous one and the marker.
fn install_commit(paths: &ProjectPaths) {
    remove_path(&prev_dir(paths));
    remove_path(&prev_json(paths));
    remove_path(&marker_path(paths));
}

fn remove_dir_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_dir_all(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

fn remove_file_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Put the previous trust back (or none, for a first trust), if a marker
/// says an install is open. Only what the install had already moved is
/// moved back: with no `trusted.prev/` the swap never started and
/// `trusted/` is still the original; `trusted.json` is replaced only when
/// `trusted.prev.json` holds the original, or there was no old trust. A
/// failure is logged and the marker kept, so the next start tries again.
/// Returns whether the install is now closed.
fn install_undo(paths: &ProjectPaths) -> bool {
    let marker = match load_json::<InstallMarker>(&marker_path(paths)) {
        Ok(Some(m)) => m,
        Ok(None) => return true,
        Err(e) => {
            eprintln!("shoephone-runner: {e}; leaving the trust install for the next start");
            return false;
        }
    };
    let restored = (|| -> io::Result<()> {
        if marker.had_old {
            if prev_dir(paths).exists() {
                remove_dir_if_present(&paths.trusted_dir())?;
                fs::rename(prev_dir(paths), paths.trusted_dir())?;
            }
            if prev_json(paths).exists() {
                remove_file_if_present(&paths.trusted_json())?;
                fs::rename(prev_json(paths), paths.trusted_json())?;
            }
        } else {
            remove_dir_if_present(&paths.trusted_dir())?;
            remove_file_if_present(&paths.trusted_json())?;
        }
        remove_dir_if_present(&paths.dir().join("trusted.next"))?;
        remove_file_if_present(&marker_path(paths))
    })();
    if let Err(e) = restored {
        eprintln!(
            "shoephone-runner: restoring the previous trust in {}: {e}; the next start retries",
            paths.dir().display()
        );
        return false;
    }
    true
}

/// No install is open, but an older runner (or a commit that could not
/// finish) may have left `trusted.prev/`. If `trusted/` is missing, that
/// is the trust: put it back. Otherwise it is a leftover.
fn recover_unmarked(paths: &ProjectPaths) {
    let restore = |from: PathBuf, to: PathBuf| {
        if from.exists()
            && !to.exists()
            && let Err(e) = fs::rename(&from, &to)
        {
            eprintln!("shoephone-runner: restoring {}: {e}", to.display());
        }
    };
    restore(prev_dir(paths), paths.trusted_dir());
    restore(prev_json(paths), paths.trusted_json());
    remove_leftovers(paths);
}

/// After [`recover_unmarked`]'s restores: drop what is now a leftover.
/// Each previous copy goes only once its live counterpart exists, so a
/// restore that failed for one of them keeps the only copy for the next
/// start.
fn remove_leftovers(paths: &ProjectPaths) {
    if paths.trusted_dir().exists() {
        remove_path(&prev_dir(paths));
    }
    if paths.trusted_json().exists() {
        remove_path(&prev_json(paths));
    }
}

impl Runner {
    /// Reads the runner's signing key and checks the daemon URL; nothing
    /// else is touched yet.
    pub fn new(cfg: RunnerConfig) -> Result<Runner, String> {
        let key = PrivateKey::read_openssh_file(&cfg.key)
            .map_err(|e| format!("cannot read the runner key {}: {e}", cfg.key.display()))?;
        if key.is_encrypted() {
            return Err(format!(
                "the runner key {} is encrypted; it must not be",
                cfg.key.display()
            ));
        }
        let client = RunnerClient::new(&cfg.daemon, &cfg.name, key)?;
        let mut recipes = BTreeMap::new();
        for (name, raw) in &cfg.recipes {
            if cfg.projects.contains_key(name) {
                return Err(format!(
                    "recipe {name}: a project has the same name; give the recipe another"
                ));
            }
            recipes.insert(name.clone(), Recipe::new(name, raw)?);
        }
        let approvers = Approvers::from_config(cfg.approval.as_ref(), &cfg.approvers)?;
        if !recipes.is_empty() && approvers.is_empty() {
            eprintln!(
                "shoephone-runner: recipes are configured and no [approvers]; every recipe \
                 request will be refused until a device key is listed"
            );
        }
        if !recipes.is_empty() {
            // Descriptor 3 is taken for the life of the process now, before
            // this runner opens a connection or starts a thread, so no
            // worker ever finds it free when it starts a command.
            exec::reserve_result_descriptor();
        }
        Ok(Runner {
            cfg: Arc::new(cfg),
            client,
            pending: BTreeMap::new(),
            unreported: Vec::new(),
            recipes: Arc::new(recipes),
            approvers: Arc::new(approvers),
            running: Vec::new(),
            catalog_due: false,
            catalog_refused: false,
            unsettled: Vec::new(),
            #[cfg(any(test, feature = "test-hooks"))]
            test_clocks: TestClocks::default(),
            #[cfg(any(test, feature = "test-hooks"))]
            test_panic: None,
        })
    }

    /// For integration tests only: make the next recipe's worker thread
    /// panic at `at`.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn test_hooks_panic(&mut self, at: Option<TestPanic>) {
        self.test_panic = at;
    }

    /// For integration tests only: wait for every recipe running now to
    /// end, then do what the next pass would do first with what they
    /// returned (journal each result and send it). Returns what that
    /// delivery returned. A test that wants a job's end without polling
    /// again calls this after [`Runner::step`].
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn test_hooks_settle(&mut self) -> Result<(), String> {
        while !self.running.is_empty() {
            if !self.running.iter().any(|r| r.handle.is_finished()) {
                std::thread::sleep(Duration::from_millis(5));
            }
            self.collect();
        }
        self.deliver()
    }

    /// How many recipes are running now, each on its own worker thread.
    pub fn running_recipes(&self) -> usize {
        self.running.len()
    }

    /// What a worker gets: shared, unchanging configuration.
    fn recipe_ctx(&self) -> RecipeCtx {
        RecipeCtx {
            cfg: self.cfg.clone(),
            recipes: self.recipes.clone(),
            approvers: self.approvers.clone(),
            #[cfg(any(test, feature = "test-hooks"))]
            test_clocks: self.test_clocks,
            #[cfg(any(test, feature = "test-hooks"))]
            test_panic: self.test_panic,
        }
    }

    /// For integration tests only: make every pending job look older on
    /// either clock, or make the wall clock look stepped back. There is no
    /// way to make a job look younger: [`Runner::age`] never reports a wall
    /// age below the real one.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn test_hooks_clocks(&mut self, clocks: TestClocks) {
        self.test_clocks = clocks;
    }

    /// For integration tests only: make the next request to `path` fail.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn test_hooks_fault(&self, path: &str, fault: crate::runner::client::Fault) {
        self.client.test_hooks_fault(path, fault);
    }

    /// A project's state directory, or, for the name of one of this
    /// runner's recipes, that recipe's. A recipe never shares a project's
    /// name, so a project's name always gets the project's directory.
    fn paths(&self, project: &str) -> Result<ProjectPaths, Failure> {
        state_paths(
            &self.cfg.state_dir,
            self.recipes.contains_key(project),
            project,
        )
        .map_err(|_| failure("unknown_project"))
    }

    fn jobs_dir(&self) -> PathBuf {
        self.cfg.state_dir.join("jobs")
    }

    fn job_dir(&self, id: u64) -> PathBuf {
        self.jobs_dir().join(id.to_string())
    }

    fn project(&self, name: &str) -> Result<&ProjectConfig, Failure> {
        self.cfg
            .projects
            .get(name)
            .ok_or_else(|| failure("unknown_project"))
    }

    fn journal(&self, project: &str) -> Option<Journal> {
        self.paths(project).ok().map(|p| Journal::new(&p))
    }

    /// A fresh job directory, 0700, under `state_dir/jobs` (0711, so a
    /// worker user can reach its own directory and list none).
    fn make_job_dir(&self, id: u64) -> Result<PathBuf, Failure> {
        let jobs = self.jobs_dir();
        let dir = self.job_dir(id);
        DirBuilder::new()
            .recursive(true)
            .mode(0o711)
            .create(&jobs)
            .and_then(|()| fs::set_permissions(&jobs, fs::Permissions::from_mode(0o711)))
            .and_then(|()| fresh_dir(&dir))
            .map_err(|_| failure("job_dir_unavailable"))?;
        Ok(dir)
    }

    /// Removes a job's directory and its root-only plan copy. Every way a
    /// job ends goes through here: the directory holds backend state
    /// (`.terraform/`) and the plan, which must not accumulate.
    fn cleanup(&self, project: &str, id: u64) {
        let dir = self.job_dir(id);
        exec::discard_plan(
            &self.cfg,
            &exec::Job {
                project,
                id,
                dir: &dir,
                module: ".",
            },
        );
        remove_path(&dir);
    }

    /// Runs `f` until it succeeds, fails for good, or [`RETRY_WINDOW`]
    /// runs out, backing off between tries.
    fn retrying<T>(&self, mut f: impl FnMut() -> Result<T, Error>) -> Result<T, Error> {
        let deadline = Instant::now() + RETRY_WINDOW;
        let mut delay = Duration::from_secs(1);
        loop {
            match f() {
                Ok(v) => return Ok(v),
                Err(e) if is_permanent(&e) || Instant::now() + delay > deadline => return Err(e),
                Err(_) => {
                    std::thread::sleep(delay);
                    delay = (delay * 2).min(MAX_BACKOFF);
                }
            }
        }
    }

    // -----------------------------------------------------------------
    // Startup

    /// Checks the sandbox, prunes old logs, clears what an earlier run left
    /// behind, turns whatever the journals left open into results, and
    /// delivers them. Run it before the first [`Runner::step`]; it can be
    /// run again after a [`StartupError::Retry`].
    pub fn startup(&mut self) -> Result<(), StartupError> {
        exec::preflight(&self.cfg);
        if let Err(e) = exec::prune_logs(&self.cfg.log_dir, self.cfg.log_days) {
            eprintln!("shoephone-runner: pruning logs: {e}");
        }
        // Nothing survives a restart in memory, so no job directory or plan
        // copy from before it can still be used by this process.
        remove_path(&self.jobs_dir());
        self.pending.clear();
        self.unreported.clear();
        // Read before anything is written: a recipe record that would stop
        // this start stops it here, with every journal as it was found.
        self.check_recipe_records()?;
        let projects: Vec<String> = self.cfg.projects.keys().cloned().collect();
        for name in &projects {
            let paths = self
                .paths(name)
                .map_err(|_| StartupError::Fatal(format!("bad project name {name:?}")))?;
            remove_path(&paths.plans_dir());
            remove_path(&paths.dir().join("incoming"));
            remove_path(&paths.dir().join("trusted.next"));
            if let Some(u) = self.recover(name, &paths)? {
                self.unreported.push(u);
            }
        }
        self.recover_stray_projects();
        for name in self.recipe_journals()? {
            self.recover_recipe_jobs(&name)?;
        }
        self.merge_duplicates()?;
        self.deliver().map_err(StartupError::Retry)?;
        self.catalog_due = true;
        self.offer_catalog();
        Ok(())
    }

    /// Reports what is open in the journal of each directory under
    /// `state_dir/projects/` that is not one of this runner's projects.
    /// The runner writes one there when it claims an approved trust or
    /// apply it has no plan for under a name it does not serve as a
    /// project (see [`Runner::orphan`]): a name it knows nothing about, or
    /// one of its recipes. A stop between that claim and its result would
    /// otherwise leave the claim unreported and the entry open for good.
    ///
    /// It acts only on a directory that holds a journal and at most a
    /// trust's nonce record ([`holds_only_a_journal`]): all that claim ever
    /// writes, or a first trust that was submitted and never installed. A
    /// directory with anything more in it was a real project's: a trusted
    /// tree, an applied record, an install marker, saved plans. Recovering
    /// one of those is [`Runner::recover`]'s work, with the project's
    /// configuration (it marks the baseline uncertain, and commits or
    /// undoes a pending trust), so such a directory is named in the log
    /// when its journal is open and is otherwise left exactly as it is,
    /// open journal included. If the project comes back into the
    /// configuration, `recover` finds it as it would have.
    ///
    /// In such a directory nothing was ever trusted or applied, so
    /// the results are: a claimed trust failed as `runner_restarted`, any
    /// other open claim an unknown outcome, a known result sent again.
    fn recover_stray_projects(&mut self) {
        let dir = self.cfg.state_dir.join("projects");
        let Ok(entries) = fs::read_dir(&dir) else {
            // No directory, or one that cannot be listed: a configured
            // project's own recovery has already said so if it matters.
            return;
        };
        let mut names: Vec<String> = entries
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_type().is_ok_and(|t| t.is_dir()))
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| !self.cfg.projects.contains_key(name))
            .collect();
        names.sort();
        for name in names {
            let Ok(paths) = ProjectPaths::new(&self.cfg.state_dir, &name) else {
                continue;
            };
            // A fault here is said and passed over: what is left of a name
            // this runner does not serve must not stop it from serving the
            // projects it has.
            let passed_over = |what: &str, e: &dyn fmt::Display| {
                eprintln!(
                    "shoephone-runner: {}, which is not one of this runner's projects: {what} \
                     ({e}); passed over, check it by hand",
                    paths.journal_json().display().to_string().escape_debug()
                );
            };
            let journal = Journal::new(&paths);
            let open = match journal.unfinished() {
                Ok(open) => open,
                Err(e) => {
                    passed_over("the journal is unreadable", &e);
                    continue;
                }
            };
            if open.is_some() && !holds_only_a_journal(paths.dir()) {
                eprintln!(
                    "shoephone-runner: {} has a job open in its journal and is not one of this \
                     runner's projects. It holds a project's state, so it is left as it is: put \
                     the project back in the configuration to have the job reported, or check \
                     it by hand",
                    paths.dir().display().to_string().escape_debug()
                );
                continue;
            }
            let (job, result, f) = match open {
                None => continue,
                Some(Unfinished::Reporting {
                    job,
                    result,
                    failure,
                }) => (job, result, failure),
                Some(open) => {
                    let (job, result, f) = match open {
                        Unfinished::Claimed { job, kind } if kind == "trust" => {
                            (job, "apply_failed", Some(failure("runner_restarted")))
                        }
                        Unfinished::Claimed { job, .. } | Unfinished::Applying { job } => {
                            (job, "outcome_unknown", None)
                        }
                        Unfinished::Reporting { .. } => unreachable!("handled above"),
                    };
                    eprintln!(
                        "shoephone-runner: job {job} of {}, which is not one of this runner's \
                         projects, was open at a restart",
                        name.escape_debug()
                    );
                    if let Err(e) = journal.report(job, result, f.as_ref()) {
                        passed_over("the journal is unwritable", &e);
                        continue;
                    }
                    (job, result.to_string(), f)
                }
            };
            self.unreported.push(Unreported {
                project: name.clone(),
                body: FinishBody {
                    id: job,
                    result,
                    failure: f.as_ref().map(view),
                    project: Some(name.clone()),
                    run: None,
                },
                install: false,
                journaled: true,
                record: Record::Project,
            });
        }
    }

    /// Looks at the recipe job records on disk, across every recipe: a
    /// job's own directory under `jobs/` (a job submitted or claimed and
    /// not yet over), and the one journal per recipe that a runner from
    /// before several recipes ran at once kept, when it is not `done`.
    /// After a clean stop there should be none. Anything that cannot be
    /// read (the `recipes/` directory, a recipe's `jobs/`, an older
    /// journal) is said, not passed over: it may hide an open record.
    pub fn open_recipe_jobs(&self) -> OpenRecipeJobs {
        let mut found = OpenRecipeJobs {
            open: 0,
            unchecked: false,
        };
        let Ok(names) = self.recipe_journals() else {
            found.unchecked = true;
            return found;
        };
        for name in names {
            let Ok(recipe) = ProjectPaths::for_recipe(&self.cfg.state_dir, &name) else {
                found.unchecked = true;
                continue;
            };
            match recipe_job_ids(&recipe) {
                Ok((ids, _)) => found.open += ids.len(),
                Err(_) => found.unchecked = true,
            }
            match Journal::new(&recipe).unfinished() {
                Ok(Some(_)) => found.open += 1,
                Ok(None) => {}
                Err(_) => found.unchecked = true,
            }
        }
        found
    }

    /// The names under `state_dir/recipes/`: every recipe that has ever
    /// journaled a claim here, whether or not the configuration still has
    /// it. None when the directory does not exist, as on a runner that has
    /// never run a recipe.
    fn recipe_journals(&self) -> Result<Vec<String>, StartupError> {
        let dir = self.cfg.state_dir.join("recipes");
        let unreadable = |e: io::Error| {
            StartupError::Fatal(format!(
                "{}: {e}; check the recipes' state by hand",
                dir.display()
            ))
        };
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(unreadable(e)),
        };
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(unreadable)?;
            // Only a directory with a name a recipe's state can have is a
            // recipe's state. Anything else here (a stray file, a name that
            // is not text) is passed over and said so: it must not stop the
            // runner, which serves Terraform jobs too.
            let name = entry.file_name();
            let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
            match name.to_str() {
                Some(name)
                    if is_dir && ProjectPaths::for_recipe(&self.cfg.state_dir, name).is_ok() =>
                {
                    names.push(name.to_string());
                }
                _ => eprintln!(
                    "shoephone-runner: {} in {} is not a recipe's state directory; passed over",
                    name.to_string_lossy().escape_debug(),
                    dir.display()
                ),
            }
        }
        names.sort();
        Ok(names)
    }

    /// Makes each job id appear once among the recovered results. Two open
    /// records for one id (a job's own journal and an older one, or two
    /// names under one id) do not come from a daemon that keeps its own rules and a sound
    /// disk. The job is then reported once: with the result both records
    /// hold when they agree, and as an unknown outcome when they do not,
    /// since nobody can say which is true. That result is written to the
    /// record that is kept before the other record is closed, so a restart
    /// in between loses nothing.
    fn merge_duplicates(&mut self) -> Result<(), StartupError> {
        let mut k = 1;
        while k < self.unreported.len() {
            let id = self.unreported[k].body.id;
            let Some(first) = (0..k).find(|&i| self.unreported[i].body.id == id) else {
                k += 1;
                continue;
            };
            let dup = self.unreported.remove(k);
            let fatal = |what: &str, e: &dyn fmt::Display| {
                StartupError::Fatal(format!(
                    "job {id} has two open records and {what} ({e}); check its state by hand"
                ))
            };
            eprintln!(
                "shoephone-runner: job {id} is open in two records ({} and {}); reported once",
                self.unreported[first].project.escape_debug(),
                dup.project.escape_debug()
            );
            let kept = &mut self.unreported[first];
            let agree = serde_json::to_value(&kept.body).ok()
                == serde_json::to_value(FinishBody {
                    project: kept.body.project.clone(),
                    ..dup.body.clone()
                })
                .ok();
            if !agree {
                kept.body.result = "outcome_unknown".to_string();
                kept.body.failure = None;
                kept.body.run = None;
                if kept.install {
                    // The trust is not reported, so it does not stand.
                    kept.install = false;
                    if let Ok(paths) = kept.record.paths(&self.cfg.state_dir, &kept.project, id) {
                        install_undo(&paths);
                    }
                }
                kept.record
                    .paths(&self.cfg.state_dir, &kept.project, id)
                    .map_err(|e| fatal("one cannot be found", &e))
                    .and_then(|paths| {
                        Journal::new(&paths)
                            .report(id, "outcome_unknown", None)
                            .map_err(|e| fatal("one cannot be written", &e))
                    })?;
            }
            let paths = dup
                .record
                .paths(&self.cfg.state_dir, &dup.project, id)
                .map_err(|e| fatal("one cannot be found", &e))?;
            if dup.install {
                install_undo(&paths);
            }
            if dup.record == Record::RecipeJob {
                forget_recipe_job(&paths).map_err(|e| fatal("one cannot be closed", &e))?;
            } else {
                Journal::new(&paths)
                    .close(id)
                    .map_err(|e| fatal("one cannot be closed", &e))?;
            }
        }
        Ok(())
    }

    /// Reads every recipe record that startup is about to act on and
    /// refuses the start if one cannot be acted on: a journal that cannot
    /// be read, or a job directory whose journal names another job. It
    /// writes nothing, so a start that is refused for one record leaves
    /// all the others in the phase they were found in. The same checks are
    /// made again as each record is recovered.
    fn check_recipe_records(&self) -> Result<(), StartupError> {
        for name in self.recipe_journals()? {
            let fatal = |what: &str, e: &dyn fmt::Display| {
                StartupError::Fatal(format!(
                    "recipe {}: {what} ({e}); check what the recipe's last run did by hand",
                    name.escape_debug()
                ))
            };
            let recipe = ProjectPaths::for_recipe(&self.cfg.state_dir, &name)
                .map_err(|e| fatal("its state directory has an unusable name", &e))?;
            Journal::new(&recipe)
                .unfinished()
                .map_err(|e| fatal("the journal is unreadable", &e))?;
            let (ids, _) =
                recipe_job_ids(&recipe).map_err(|e| fatal("its jobs cannot be listed", &e))?;
            for id in ids {
                let job = ProjectPaths::for_recipe_job(&self.cfg.state_dir, &name, id)
                    .map_err(|e| fatal("its state directory has an unusable name", &e))?;
                let open = Journal::new(&job)
                    .unfinished()
                    .map_err(|e| fatal("the journal is unreadable", &e))?;
                if let Some(
                    Unfinished::Claimed { job: named, .. }
                    | Unfinished::Applying { job: named }
                    | Unfinished::Reporting { job: named, .. },
                ) = open
                    && named != id
                {
                    return Err(fatal(
                        "a job's journal names another job",
                        &format_args!("{}", job.journal_json().display()),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Everything recipe `name` left open, queued as results to deliver:
    /// the journal of each job under its `jobs/`, and the one journal a
    /// runner from before several recipes ran at once kept in the recipe's
    /// own directory. Each open job is reported once and none is run. A job
    /// directory with nothing open in it (a scope submitted and never
    /// claimed, whose approval this process could not act on anyway) is
    /// removed.
    fn recover_recipe_jobs(&mut self, name: &str) -> Result<(), StartupError> {
        let fatal = |what: &str, e: &dyn fmt::Display| {
            StartupError::Fatal(format!(
                "recipe {}: {what} ({e}); check what the recipe's last run did by hand",
                name.escape_debug()
            ))
        };
        let recipe = ProjectPaths::for_recipe(&self.cfg.state_dir, name)
            .map_err(|e| fatal("its state directory has an unusable name", &e))?;
        if let Some(u) = self.recover_recipe(name, &recipe, Record::RecipeLegacy, None)? {
            self.unreported.push(u);
        }
        let (ids, stray) =
            recipe_job_ids(&recipe).map_err(|e| fatal("its jobs cannot be listed", &e))?;
        for entry in stray {
            eprintln!(
                "shoephone-runner: {} among the jobs of recipe {} is not a job's state \
                 directory; passed over",
                entry.escape_debug(),
                name.escape_debug()
            );
        }
        for id in ids {
            let job = ProjectPaths::for_recipe_job(&self.cfg.state_dir, name, id)
                .map_err(|e| fatal("its state directory has an unusable name", &e))?;
            match self.recover_recipe(name, &job, Record::RecipeJob, Some(id))? {
                Some(u) => self.unreported.push(u),
                None => {
                    if let Err(e) = forget_recipe_job(&job) {
                        eprintln!(
                            "shoephone-runner: removing the state of job {id} of recipe {}: {e}",
                            name.escape_debug()
                        );
                    }
                }
            }
        }
        Ok(())
    }

    /// What one recipe journal left open, as a result to deliver. A claim
    /// with nothing started is a failed run that ran nothing; a command
    /// that started and never returned is an unknown outcome; a result that
    /// was known is sent again with its run report. `expect` is the job a
    /// job directory is named for: a journal there that names another job
    /// is not acted on.
    fn recover_recipe(
        &self,
        name: &str,
        paths: &ProjectPaths,
        record: Record,
        expect: Option<u64>,
    ) -> Result<Option<Unreported>, StartupError> {
        let fatal = |what: &str, e: &dyn fmt::Display| {
            StartupError::Fatal(format!(
                "recipe {}: {what} ({e}); check what the recipe's last run did by hand",
                name.escape_debug()
            ))
        };
        let journal = Journal::new(paths);
        let open = journal
            .unfinished()
            .map_err(|e| fatal("the journal is unreadable", &e))?;
        // Checked before anything is written: a journal that names another
        // job than its directory does is left exactly as it was found.
        if let (Some(expect), Some(open)) = (expect, &open) {
            let (Unfinished::Claimed { job, .. }
            | Unfinished::Applying { job }
            | Unfinished::Reporting { job, .. }) = open;
            if job != &expect {
                return Err(fatal(
                    "a job's journal names another job",
                    &format_args!("{}", paths.journal_json().display()),
                ));
            }
        }
        let (job, result, f, run) = match open {
            None => return Ok(None),
            Some(Unfinished::Reporting {
                job,
                result,
                failure,
            }) => {
                let run = journal
                    .reported_run()
                    .map_err(|e| fatal("the journal is unreadable", &e))?;
                (job, result, failure, run)
            }
            Some(open) => {
                let (result, f) = open_recipe_result(&open, "runner_restarted");
                let (Unfinished::Claimed { job, .. }
                | Unfinished::Applying { job }
                | Unfinished::Reporting { job, .. }) = open;
                eprintln!(
                    "shoephone-runner: job {job} of recipe {} was open at a restart",
                    name.escape_debug()
                );
                journal
                    .report(job, result, f.as_ref())
                    .map_err(|e| fatal("the journal is unwritable", &e))?;
                (job, result.to_string(), f, None)
            }
        };
        Ok(Some(Unreported {
            project: name.to_string(),
            body: FinishBody {
                id: job,
                result,
                failure: f.as_ref().map(view),
                project: Some(name.to_string()),
                run,
            },
            install: false,
            journaled: true,
            record,
        }))
    }

    /// What a project's journal left open, as a result to deliver.
    fn recover(
        &self,
        project: &str,
        paths: &ProjectPaths,
    ) -> Result<Option<Unreported>, StartupError> {
        let fatal = |what: &str, e: &dyn fmt::Display| {
            StartupError::Fatal(format!(
                "project {project}: {what} ({e}); check the project's state by hand"
            ))
        };
        let journal = Journal::new(paths);
        let open = journal
            .unfinished()
            .map_err(|e| fatal("the journal is unreadable", &e))?;
        let marker = marker_path(paths).exists();
        if !marker {
            recover_unmarked(paths);
        }
        let (job, result, f, install) = match open {
            None => {
                if marker {
                    install_undo(paths);
                }
                return Ok(None);
            }
            Some(Unfinished::Reporting {
                job,
                result,
                failure,
            }) => {
                let install = marker && result == "trusted";
                if marker && !install {
                    install_undo(paths);
                }
                (job, result, failure, install)
            }
            Some(open) => {
                if marker {
                    install_undo(paths);
                }
                let (job, result, f) = match open {
                    Unfinished::Claimed { job, kind } if kind == "trust" => {
                        (job, "apply_failed", Some(failure("runner_restarted")))
                    }
                    Unfinished::Claimed { job, .. } | Unfinished::Applying { job } => {
                        self.mark_uncertain(paths, None)
                            .map_err(|e| fatal("applied.json", &e))?;
                        (job, "outcome_unknown", None)
                    }
                    Unfinished::Reporting { .. } => unreachable!("handled above"),
                };
                eprintln!("shoephone-runner: job {job} of {project} was open at a restart");
                journal
                    .report(job, result, f.as_ref())
                    .map_err(|e| fatal("the journal is unwritable", &e))?;
                (job, result.to_string(), f, false)
            }
        };
        Ok(Some(Unreported {
            project: project.to_string(),
            body: FinishBody {
                id: job,
                result,
                failure: f.as_ref().map(view),
                project: Some(project.to_string()),
                run: None,
            },
            install,
            journaled: true,
            record: Record::Project,
        }))
    }

    // -----------------------------------------------------------------
    // Results

    /// Sends one `finish`. A permanent refusal of what may be a retry is
    /// checked against the job's status: if the daemon already has this
    /// very result, the earlier send arrived and only its reply was lost.
    /// If the daemon no longer knows the job at all (it restarted), an apply
    /// result is sent again as `outcome_unknown`, the one result it records
    /// for a job it forgot, so the ledger still gets a line for it.
    fn send_finish(&self, body: &FinishBody) -> Sent {
        match self.client.finish(body) {
            Ok(()) => Sent::Delivered,
            Err(e) if is_permanent(&e) => match self.client.job(body.id) {
                Ok(Some(st)) if st.result.as_deref() == Some(body.result.as_str()) => {
                    Sent::Delivered
                }
                Ok(None)
                    if matches!(
                        body.result.as_str(),
                        "applied" | "apply_failed" | "ran" | "recipe_failed"
                    ) =>
                {
                    eprintln!(
                        "shoephone-runner: the daemon no longer knows job {}; reporting its {} as outcome_unknown",
                        body.id, body.result
                    );
                    let unknown = FinishBody {
                        id: body.id,
                        result: "outcome_unknown".to_string(),
                        failure: None,
                        project: body.project.clone(),
                        run: None,
                    };
                    match self.client.finish(&unknown) {
                        Ok(()) => Sent::Delivered,
                        Err(e) if is_permanent(&e) => {
                            eprintln!(
                                "shoephone-runner: outcome_unknown for job {} refused: {e}",
                                body.id
                            );
                            Sent::Refused
                        }
                        Err(e) => Sent::Transient(format!("finish: {e}")),
                    }
                }
                Ok(_) => {
                    eprintln!(
                        "shoephone-runner: finish {} of job {} refused: {e}",
                        body.result, body.id
                    );
                    Sent::Refused
                }
                Err(e) => Sent::Transient(format!("job status: {e}")),
            },
            Err(e) => Sent::Transient(format!("finish: {e}")),
        }
    }

    /// Writes a result to its journal when it is known, not when its turn to
    /// be sent comes: several results may be waiting behind one the daemon
    /// cannot take yet, and each must survive a restart. If this fails,
    /// [`Runner::deliver`] tries again before it sends.
    fn journal_now(&self, u: &mut Unreported) {
        match self.journal_result(u) {
            Ok(()) => u.journaled = true,
            Err(e) => eprintln!("shoephone-runner: {e}"),
        }
    }

    fn journal_result(&self, u: &Unreported) -> Result<(), String> {
        let f = u.body.failure.as_ref().map(|f| Failure {
            category: f.category.clone(),
            addresses: f.addresses.clone(),
            detail: f.detail.clone(),
            errors: f.errors.clone(),
        });
        u.record
            .paths(&self.cfg.state_dir, &u.project, u.body.id)
            .map_err(|e| format!("journal for job {}: {e}", u.body.id))
            .and_then(|paths| {
                Journal::new(&paths)
                    .report_run(u.body.id, &u.body.result, f.as_ref(), u.body.run.as_ref())
                    .map_err(|e| format!("journal for job {}: {e}", u.body.id))
            })
    }

    /// Delivers every unreported result, oldest first. Stops at the first
    /// transient failure; nothing new is polled until all are through.
    fn deliver(&mut self) -> Result<(), String> {
        while let Some(u) = self.unreported.first() {
            if !u.journaled {
                // Journal first: a result sent but never written down would
                // be lost to a crash after the send.
                self.journal_result(u)?;
                self.unreported[0].journaled = true;
            }
            let u = &self.unreported[0];
            let delivered = match self.send_finish(&u.body) {
                Sent::Delivered => true,
                Sent::Refused => false,
                Sent::Transient(e) => return Err(e),
            };
            let u = self.unreported.remove(0);
            if let Ok(paths) = u.record.paths(&self.cfg.state_dir, &u.project, u.body.id) {
                if u.record == Record::RecipeJob {
                    // Over: the job's own directory goes, journal and nonce
                    // record together.
                    if let Err(e) = forget_recipe_job(&paths) {
                        eprintln!("shoephone-runner: journal for job {}: {e}", u.body.id);
                    }
                    continue;
                }
                if u.install {
                    if delivered {
                        install_commit(&paths);
                    } else {
                        // The daemon did not record the trust, so neither
                        // does the runner.
                        install_undo(&paths);
                    }
                }
                if let Err(e) = Journal::new(&paths).close(u.body.id) {
                    eprintln!("shoephone-runner: journal for job {}: {e}", u.body.id);
                }
            }
        }
        Ok(())
    }

    /// Queues a claimed job's result, then journals and delivers it. If
    /// the journal cannot be written nothing is sent and the error is
    /// returned; the next pass tries the journal again first.
    fn report(
        &mut self,
        project: &str,
        id: u64,
        result: &str,
        f: Option<Failure>,
        install: bool,
    ) -> Result<(), String> {
        let mut unreported = Unreported {
            project: project.to_string(),
            body: FinishBody {
                id,
                result: result.to_string(),
                failure: f.as_ref().map(view),
                project: Some(project.to_string()),
                run: None,
            },
            install,
            journaled: false,
            record: Record::Project,
        };
        self.journal_now(&mut unreported);
        self.unreported.push(unreported);
        self.deliver()
    }

    /// [`Runner::report`] for a claimed recipe job: the result, its failure
    /// and its run report, journaled in the job's own journal.
    fn report_recipe(
        &mut self,
        recipe: &str,
        id: u64,
        result: &str,
        f: Option<Failure>,
        run: Option<RunView>,
    ) -> Result<(), String> {
        let mut unreported = Unreported {
            project: recipe.to_string(),
            body: FinishBody {
                id,
                result: result.to_string(),
                failure: f.as_ref().map(view),
                project: Some(recipe.to_string()),
                run,
            },
            install: false,
            journaled: false,
            record: Record::RecipeJob,
        };
        self.journal_now(&mut unreported);
        self.unreported.push(unreported);
        self.deliver()
    }

    // -----------------------------------------------------------------
    // The catalog

    /// What this runner can run, as the daemon lists it for agents: names,
    /// descriptions, parameter declarations, timeouts and definition
    /// digests. A recipe whose program cannot be read now is left out, so a
    /// request for it is refused before it is queued.
    fn catalog(&self) -> CatalogBody {
        let mut recipes = Vec::new();
        for (name, recipe) in self.recipes.iter() {
            if recipes.len() == MAX_CATALOG_RECIPES {
                eprintln!(
                    "shoephone-runner: only the first {MAX_CATALOG_RECIPES} recipes are listed"
                );
                break;
            }
            match recipe.catalog_entry() {
                Ok(entry) => recipes.push(entry),
                Err(f) => eprintln!(
                    "shoephone-runner: recipe {name} is not listed: {}",
                    f.category
                ),
            }
        }
        CatalogBody { recipes }
    }

    /// Uploads the catalog when one is due. Never an error for the loop:
    /// trust and apply go on whatever the daemon says here. A daemon that
    /// does not know the endpoint (404: it is older than this runner) is
    /// carried on without, and so is one that refuses the catalog; an upload
    /// that could not be sent is tried again on the next pass. A runner
    /// with no recipes sends nothing at all.
    fn offer_catalog(&mut self) {
        if self.recipes.is_empty() || !self.catalog_due || self.catalog_refused {
            self.catalog_due = false;
            return;
        }
        let body = self.catalog();
        match self.client.upload_catalog(&body) {
            Ok(reply) => {
                self.catalog_due = false;
                for u in &reply.unlisted {
                    eprintln!(
                        "shoephone-runner: the daemon did not list recipe {}: {}",
                        u.name.escape_debug(),
                        u.why.escape_debug()
                    );
                }
                for name in &reply.missing {
                    eprintln!(
                        "shoephone-runner: the daemon expects recipe {} from this runner, and the catalog does not have it",
                        name.escape_debug()
                    );
                }
            }
            Err(Error::Daemon { http: 404, .. }) => {
                self.catalog_due = false;
                eprintln!(
                    "shoephone-runner: the daemon does not take a recipe catalog (it is older than this runner); recipes stay unavailable until it asks for one"
                );
            }
            Err(e) if is_permanent(&e) => {
                self.catalog_due = false;
                self.catalog_refused = true;
                eprintln!(
                    "shoephone-runner: the daemon refused the recipe catalog: {e}; recipes stay unavailable until this runner restarts"
                );
            }
            Err(e) => {
                eprintln!("shoephone-runner: recipe catalog not sent: {e}; trying again");
            }
        }
    }

    // -----------------------------------------------------------------
    // The loop

    /// One pass: take in what the workers that ended have returned, deliver
    /// any unreported result, claim a recipe approval that was waiting for
    /// room, then poll once and act on the answer. An error means the
    /// daemon could not be reached or refused the conversation, and [`run`]
    /// backs off. A job's own failure is reported to the daemon, not
    /// returned. A recipe that is claimed here is started on a worker
    /// thread and the pass returns while it runs.
    pub fn step(&mut self) -> Result<(), String> {
        self.collect();
        self.deliver()?;
        self.settle_orphans()?;
        // A request can take a while, and a termination signal can arrive
        // during any of them. Nothing is claimed or asked for after it.
        if signal::seen() {
            return Ok(());
        }
        self.claim_deferred()?;
        let job = self.client.poll().map_err(|e| format!("poll: {e}"))?;
        if self.client.take_catalog_wanted() {
            self.catalog_due = true;
        }
        self.offer_catalog();
        // The daemon is not trusted to name a job once. An answer about a
        // job that a worker is running, or whose result is not delivered
        // yet, is not acted on in any way: that job's directories, journal
        // and nonce record belong to its run until it is over.
        let job = job.filter(|j| !self.ignored_as_busy(j));
        // The answer says something about one job at most. What became of
        // every other job this runner submitted is asked, not assumed.
        let others = self.check_pending(job.as_ref().map(|j| j.id));
        let acted = match job {
            Some(j) if j.state == "approved" && signal::seen() => {
                // Not claimed, so nothing starts that the stop would have
                // to wait for. The next start claims it and fails it
                // `plan_lost`, like any approval it has no plan for.
                eprintln!(
                    "shoephone-runner: job {} is approved, but this runner was told to stop; not \
                     claimed",
                    j.id
                );
                Ok(())
            }
            Some(j) if j.state == "approved" => self.on_approved(j),
            Some(j) => {
                // Handed out as new work again: what was planned for it
                // before is void.
                if let Some(p) = self.pending.remove(&j.id) {
                    self.close_record(&p);
                    self.cleanup(&p.project, p.id);
                }
                self.on_work(j)
            }
            None => Ok(()),
        };
        acted.and(others)
    }

    /// True while job `id` is busy: a worker is running it, or its result
    /// is known and not yet delivered. Together these are the busy ids. An
    /// id is busy from the moment its worker is started until its result
    /// has been delivered or refused for good; at a stop, a result still
    /// undelivered is in its journal for the next start. Both lists are
    /// touched by the polling thread only.
    fn busy(&self, id: u64) -> bool {
        self.running.iter().any(|r| r.id == id) || self.unreported.iter().any(|u| u.body.id == id)
    }

    /// Whether a poll's answer names a busy job, in which case it is logged
    /// and nothing at all is done with it: no job directory is made, no
    /// nonce is recorded, nothing is journaled, claimed or removed, and no
    /// second worker is started.
    fn ignored_as_busy(&self, j: &RunnerJob) -> bool {
        let busy = self.busy(j.id);
        if busy {
            eprintln!(
                "shoephone-runner: the daemon handed out job {} again ({}, {}) while this \
                 runner is still running or reporting it; ignored",
                j.id,
                j.kind.escape_debug(),
                j.state.escape_debug()
            );
        }
        busy
    }

    /// Looks at every job this runner submitted, other than `except` (the
    /// job the poll just answered about): has it ended without coming back
    /// for a claim (declined, timed out, killed, refused), or was a claim's
    /// answer lost? A job the daemon still has waiting or approved is kept.
    /// An approved recipe is marked, so it is claimed on a later pass when
    /// there is room (see [`Runner::claim_deferred`]); a trust or an apply
    /// is claimed when the poll hands it out, as it always was.
    fn check_pending(&mut self, except: Option<u64>) -> Result<(), String> {
        let ids: Vec<u64> = self
            .pending
            .keys()
            .copied()
            .filter(|id| Some(*id) != except)
            .collect();
        let mut first_error = None;
        for id in ids {
            // Never true while the lists are kept as they are (a job leaves
            // `pending` when it is claimed); checked all the same, because
            // what follows may remove the job's state.
            if self.busy(id) {
                continue;
            }
            let Some(mut p) = self.pending.remove(&id) else {
                continue;
            };
            let status = match self.client.job(p.id) {
                Ok(s) => s,
                Err(e) => {
                    self.pending.insert(id, p);
                    first_error.get_or_insert(format!("job status: {e}"));
                    continue;
                }
            };
            let done = match status.as_ref().map(|s| s.state.as_str()) {
                // Our claim reached the daemon but its answer did not reach us.
                // A recipe's approval went with that answer, so nothing can
                // be verified and nothing can run: the job is failed here,
                // on this thread. No worker is started for it, so however
                // many jobs the daemon says are claimed, none of them counts
                // against the limit on running recipes or goes past it.
                Some("claimed") if matches!(p.work, Work::Recipe { .. }) => {
                    eprintln!(
                        "shoephone-runner: job {}: not run: its claim's answer was lost, and the \
                         approval with it",
                        p.id
                    );
                    self.cleanup(&p.project, p.id);
                    self.report_recipe(
                        &p.project,
                        p.id,
                        "recipe_failed",
                        Some(failure("approval_unverified")),
                        None,
                    )
                }
                Some("claimed") => self.execute(p, None),
                Some(state @ ("queued" | "working" | "waiting" | "approved")) => {
                    p.approved = state == "approved" && matches!(p.work, Work::Recipe { .. });
                    self.pending.insert(id, p);
                    Ok(())
                }
                _ => {
                    self.close_record(&p);
                    self.cleanup(&p.project, p.id);
                    Ok(())
                }
            };
            if let Err(e) = done {
                first_error.get_or_insert(e);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// The journal that records `p`: a recipe job's own, or its project's.
    fn journal_of(&self, p: &Pending) -> Option<Journal> {
        if matches!(p.work, Work::Recipe { .. }) {
            ProjectPaths::for_recipe_job(&self.cfg.state_dir, &p.project, p.id)
                .ok()
                .map(|paths| Journal::new(&paths))
        } else {
            self.journal(&p.project)
        }
    }

    /// Ends `p`'s record with no result to send: its claim never happened,
    /// or the job ended without one. A recipe job's directory goes, nonce
    /// record included, so nothing can spend that nonce afterward.
    fn close_record(&self, p: &Pending) {
        if matches!(p.work, Work::Recipe { .. }) {
            self.forget_recipe_job(&p.project, p.id);
        } else if let Some(journal) = self.journal(&p.project) {
            let _ = journal.close(p.id);
        }
    }

    /// Removes the state directory of job `id` of `recipe`.
    fn forget_recipe_job(&self, recipe: &str, id: u64) {
        if let Ok(paths) = ProjectPaths::for_recipe_job(&self.cfg.state_dir, recipe, id)
            && let Err(e) = forget_recipe_job(&paths)
        {
            // The name may be the daemon's own text (a job it handed out):
            // escaped, like every such text in this log, so it cannot start
            // a line of its own.
            eprintln!(
                "shoephone-runner: removing the state of job {id} of recipe {}: {e}",
                recipe.escape_debug()
            );
        }
    }

    /// Whether this runner will start another run of `recipe` now: fewer
    /// than its own limit are running, and none of this recipe unless the
    /// recipe is `parallel`. The runner's own rule, kept whatever the
    /// daemon hands out.
    fn may_start(&self, recipe: &str) -> bool {
        let limit = usize::try_from(self.cfg.max_running_recipes).unwrap_or(usize::MAX);
        if self.running.len() >= limit {
            return false;
        }
        self.recipes.get(recipe).is_some_and(Recipe::parallel)
            || !self.running.iter().any(|r| r.recipe == recipe)
    }

    /// Claims each recipe approval that was left waiting for room (see
    /// [`Runner::on_approved`]) and now has it. The runner does not wait to
    /// be handed the job again: a daemon that hands out something else
    /// meanwhile, or nothing, does not strand it.
    fn claim_deferred(&mut self) -> Result<(), String> {
        let waiting: Vec<u64> = self
            .pending
            .iter()
            .filter(|(_, p)| p.approved)
            .map(|(id, _)| *id)
            .collect();
        for id in waiting {
            let room = self
                .pending
                .get(&id)
                .is_some_and(|p| self.may_start(&p.project));
            if room && let Some(p) = self.pending.remove(&id) {
                self.claim(p)?;
            }
        }
        Ok(())
    }

    fn on_approved(&mut self, j: RunnerJob) -> Result<(), String> {
        if self.busy(j.id) {
            return Ok(());
        }
        let Some(mut p) = self.pending.remove(&j.id) else {
            return self.orphan(&j);
        };
        if matches!(p.work, Work::Recipe { .. }) && !self.may_start(&p.project) {
            // Over the runner's own limit: not claimed and not failed. It is
            // claimed on a later pass, when a running recipe has ended.
            if !p.approved {
                eprintln!(
                    "shoephone-runner: job {} of recipe {} is approved and waits for a running \
                     recipe to end ({} running)",
                    p.id,
                    p.project.escape_debug(),
                    self.running.len()
                );
            }
            p.approved = true;
            self.pending.insert(p.id, p);
            return Ok(());
        }
        self.claim(p)
    }

    /// Journals the claim of `p`, sends it, and acts on the answer.
    fn claim(&mut self, mut p: Pending) -> Result<(), String> {
        let journal = self.journal_of(&p);
        if let Some(journal) = &journal
            && let Err(e) = journal.claim(p.id, p.work.kind())
        {
            // Without the record a crash could not be reported; leave the
            // approval to expire rather than act on it unjournaled.
            eprintln!("shoephone-runner: journal for job {}: {e}", p.id);
            self.cleanup(&p.project, p.id);
            return Err(format!("journal: {e}"));
        }
        match self.client.claim(p.id) {
            Ok(reply) => self.execute(p, Some(reply)),
            Err(e) if is_permanent(&e) => {
                eprintln!("shoephone-runner: claim of job {} refused: {e}", p.id);
                self.close_record(&p);
                self.cleanup(&p.project, p.id);
                Ok(())
            }
            Err(e) => {
                // It may have arrived; `check_pending` finds out, and only
                // what it finds decides whether the claim is sent again.
                p.approved = false;
                self.pending.insert(p.id, p);
                Err(format!("claim: {e}"))
            }
        }
    }

    /// An approval this process has no plan for (it restarted after the
    /// submit): claim it and fail it, so it ends now with nothing applied.
    fn orphan(&mut self, j: &RunnerJob) -> Result<(), String> {
        if self.busy(j.id) {
            return Ok(());
        }
        if j.kind == "recipe" {
            return self.orphan_recipe(j);
        }
        // The daemon is not trusted to pair a kind with a name. A trust or
        // an apply whose project is one of this runner's recipes is claimed
        // and failed like any other approval there is no plan for, so it
        // does not sit at the head of every poll until it lapses. Its
        // record is a project's journal, by the job's kind, whatever the
        // name is, from the claim to the result.
        if self.recipes.contains_key(&j.project) {
            eprintln!(
                "shoephone-runner: job {} is a {} for {:?}, which is a recipe here; claimed and \
                 failed, nothing run",
                j.id,
                j.kind.escape_debug(),
                j.project
            );
        }
        let journal = state_paths(&self.cfg.state_dir, false, &j.project)
            .ok()
            .map(|p| Journal::new(&p));
        if let Some(journal) = &journal
            && let Err(e) = journal.claim(j.id, &j.kind)
        {
            return Err(format!("journal: {e}"));
        }
        match self.client.claim(j.id) {
            Ok(_) => self.report(
                &j.project,
                j.id,
                "apply_failed",
                Some(failure("plan_lost")),
                false,
            ),
            Err(e) if is_permanent(&e) => {
                if let Some(journal) = &journal {
                    let _ = journal.close(j.id);
                }
                Ok(())
            }
            Err(e) => Err(format!("claim: {e}")),
        }
    }

    /// [`Runner::orphan`] for a recipe: claim the approval this process has
    /// no arguments for, and report it failed with nothing run. The journal
    /// is the job's own under the recipe's name, whether or not the
    /// configuration still has the recipe. No limit on running recipes
    /// applies: nothing is run.
    fn orphan_recipe(&mut self, j: &RunnerJob) -> Result<(), String> {
        if self.busy(j.id) {
            return Ok(());
        }
        // The other half of the note in `orphan`: a recipe job named after
        // one of this runner's projects is claimed and failed too, recorded
        // as a recipe job, by its kind.
        if self.cfg.projects.contains_key(&j.project) {
            eprintln!(
                "shoephone-runner: job {} is a recipe named {:?}, which is a project here; claimed \
                 and failed, nothing run",
                j.id, j.project
            );
        }
        let journal = ProjectPaths::for_recipe_job(&self.cfg.state_dir, &j.project, j.id)
            .ok()
            .map(|p| Journal::new(&p));
        if let Some(journal) = &journal
            && let Err(e) = journal.claim(j.id, "recipe")
        {
            return Err(format!("journal: {e}"));
        }
        let known = (j.project.clone(), j.id);
        match self.client.claim(j.id) {
            Ok(_) => {
                self.unsettled.retain(|u| *u != known);
                self.report_recipe(
                    &j.project,
                    j.id,
                    "recipe_failed",
                    Some(failure("plan_lost")),
                    None,
                )
            }
            Err(e) if is_permanent(&e) => {
                self.unsettled.retain(|u| *u != known);
                self.forget_recipe_job(&j.project, j.id);
                Ok(())
            }
            Err(e) => {
                // It may have arrived. Nothing is pending for this job, so
                // `check_pending` will never look; remember it, or the
                // job's journal entry would stay open until a restart.
                if !self.unsettled.contains(&known) {
                    self.unsettled.push(known);
                }
                Err(format!("claim: {e}"))
            }
        }
    }

    /// True when a job this runner holds now is job `id` of recipe `name`
    /// itself: submitted, running, or with a result to send. Its record is
    /// the directory an orphan of that name and id was using.
    fn has_taken_over(&self, name: &str, id: u64) -> bool {
        self.pending
            .get(&id)
            .is_some_and(|p| matches!(p.work, Work::Recipe { .. }) && p.project == name)
            || self.running.iter().any(|r| r.id == id && r.recipe == name)
            || self
                .unreported
                .iter()
                .any(|u| u.body.id == id && u.record == Record::RecipeJob && u.project == name)
    }

    /// Settles each recipe claim whose answer was lost (see
    /// [`Runner::orphan_recipe`]) by asking the daemon what became of the
    /// job. Claimed: the claim arrived, so the job is reported failed with
    /// nothing run, as it would have been. Still approved: the claim never
    /// arrived, and the next poll hands the job out again. Anything else,
    /// or a job the daemon no longer knows: it ended without this runner,
    /// and the journal entry is closed. A status that cannot be read leaves
    /// the job for the next pass. Does nothing, and asks nothing, when no
    /// such claim is open.
    fn settle_orphans(&mut self) -> Result<(), String> {
        let mut open = std::mem::take(&mut self.unsettled).into_iter();
        while let Some((name, id)) = open.next() {
            // While this runner has a job of its own under the id
            // (submitted, running, or with a result to send), nothing is
            // asked and no state is touched. If that job is this very
            // recipe's (the id was handed out again as new work under the
            // same name, and planned), it has taken over the record, whose
            // directory now holds the nonce its approval will need: the
            // orphan is dropped from the list. If it is some other job that
            // shares the id (another kind, another recipe), the orphan's
            // own record is still open and still nobody's: it stays on the
            // list and is settled once that job is out of the way.
            if self.busy(id) || self.pending.contains_key(&id) {
                if !self.has_taken_over(&name, id) {
                    self.unsettled.push((name, id));
                }
                continue;
            }
            let state = match self.client.job(id) {
                Ok(status) => status.map(|s| s.state),
                Err(_) => {
                    self.unsettled.push((name, id));
                    continue;
                }
            };
            match state.as_deref() {
                Some("claimed") => {
                    let sent = self.report_recipe(
                        &name,
                        id,
                        "recipe_failed",
                        Some(failure("plan_lost")),
                        None,
                    );
                    if let Err(e) = sent {
                        // The result is queued and journaled; the rest
                        // wait for the next pass.
                        self.unsettled.extend(open);
                        return Err(e);
                    }
                }
                Some("approved") => self.unsettled.push((name, id)),
                _ => self.forget_recipe_job(&name, id),
            }
        }
        Ok(())
    }

    fn on_work(&mut self, j: RunnerJob) -> Result<(), String> {
        if self.busy(j.id) {
            return Ok(());
        }
        if signal::seen() {
            return self.refuse(&j, "plan_failed", failure("runner_stopping"));
        }
        if self.pending.len() >= MAX_PENDING {
            // More submitted jobs than a daemon that keeps its own rules can have open.
            eprintln!(
                "shoephone-runner: job {} refused: {} submitted jobs are already waiting",
                j.id,
                self.pending.len()
            );
            return self.refuse(&j, "plan_failed", failure("runner_busy"));
        }
        let job_dir = match self.make_job_dir(j.id) {
            Ok(d) => d,
            Err(f) => return self.refuse(&j, "plan_failed", f),
        };
        let planned = match j.kind.as_str() {
            "trust" => self.plan_trust(&j, &job_dir),
            "apply" => self.plan_apply(&j, &job_dir),
            "recipe" => self.plan_recipe(&j, &job_dir),
            _ => Err(refused("unknown_kind")),
        };
        // A plan does not outlive this process. Told to stop, the runner
        // says so now, rather than have a person asked to approve a job
        // that could only end `plan_lost`.
        let planned = match planned {
            Ok(_) | Err(Stop::Cancelled) if signal::seen() => {
                Err(plan_failed(failure("runner_stopping")))
            }
            other => other,
        };
        let (work, scope, display) = match planned {
            Ok(x) => x,
            Err(Stop::Refuse(result, f)) => {
                self.cleanup(&j.project, j.id);
                if j.kind == "recipe" {
                    self.forget_recipe_job(&j.project, j.id);
                }
                return self.refuse(&j, result, f);
            }
            Err(Stop::Cancelled) => {
                eprintln!(
                    "shoephone-runner: job {} ended while it was planned; stopped",
                    j.id
                );
                self.cleanup(&j.project, j.id);
                return Ok(());
            }
        };
        let checks_approval =
            self.cfg.checks_terraform() && matches!(scope, JobScopeWire::Apply(_));
        // A trust with no baseline where the daemon records one: what was
        // trusted is not stood on (see `Runner::stands`).
        let replaces = match (&scope, &j.trusted) {
            (JobScopeWire::Trust(t), Some(rec)) if t.baseline.is_none() => Some(rec.digest.clone()),
            _ => None,
        };
        let body = SubmitBody {
            id: j.id,
            scope,
            display,
            checks_approval,
            replaces,
        };
        let pending = Pending {
            id: j.id,
            project: j.project.clone(),
            job_dir,
            scope: body.scope.clone(),
            work,
            submitted: Instant::now(),
            submitted_wall: SystemTime::now(),
            approved: false,
        };
        match self.client.submit(&body) {
            Ok(()) => {
                self.pending.insert(pending.id, pending);
                Ok(())
            }
            Err(e) if is_permanent(&e) => {
                eprintln!("shoephone-runner: submit of job {} refused: {e}", j.id);
                self.cleanup(&j.project, j.id);
                if j.kind == "recipe" {
                    self.forget_recipe_job(&j.project, j.id);
                }
                self.refuse(&j, "plan_failed", failure("submit_refused"))
            }
            Err(e) => {
                // It may have arrived; `check_pending` finds out.
                self.pending.insert(pending.id, pending);
                Err(format!("submit: {e}"))
            }
        }
    }

    fn refuse(&self, j: &RunnerJob, result: &str, f: Failure) -> Result<(), String> {
        let body = RefuseBody {
            id: j.id,
            result: result.to_string(),
            failure: view(&f),
        };
        match self.retrying(|| self.client.refuse(&body)) {
            Ok(()) => Ok(()),
            Err(e) if is_permanent(&e) => {
                eprintln!("shoephone-runner: refuse of job {} refused: {e}", j.id);
                Ok(())
            }
            Err(e) => Err(format!("refuse: {e}")),
        }
    }

    // -----------------------------------------------------------------
    // Trust

    /// The local trusted record, checked against the tree on disk: the
    /// tree's digest must still equal the one recorded.
    fn local_trust(&self, pcfg: &ProjectConfig, paths: &ProjectPaths) -> Option<(Trusted, Tree)> {
        let local: Trusted = load_json(&paths.trusted_json()).ok().flatten()?;
        let tree = tree::execution_input(&paths.trusted_dir(), &pcfg.path, &local.modes).ok()?;
        (tree::digest(&tree) == local.digest).then_some((local, tree))
    }

    /// Whether this runner builds on the trust it holds. With the check on,
    /// only on one installed after an approval it verified.
    fn stands(&self, local: &Trusted) -> bool {
        !self.cfg.checks_terraform() || local.verified
    }

    /// Root's own review of `archive`, unpacked into the fresh directory
    /// `into`, against `baseline` (the trusted tree). Applies the worker's
    /// `no_changes` rule too.
    fn root_review(
        &self,
        project: &str,
        pcfg: &ProjectConfig,
        paths: &ProjectPaths,
        baseline: Option<&Trusted>,
        archive: &[u8],
        into: &Path,
    ) -> Result<(Review, Modes), Failure> {
        fresh_dir(into).map_err(|_| failure("job_dir_unavailable"))?;
        let modes = tree::unpack(archive, into, &Limits::default())?;
        let trusted = paths.trusted_dir();
        let r = review::review(
            baseline.map(|t| (trusted.as_path(), &t.modes)),
            (into, &modes),
            project,
            pcfg,
            POLICY_VERSION,
        )?;
        if r.scope.baseline.is_some() && r.scope.files_changed == 0 {
            return Err(failure("no_changes"));
        }
        Ok((r, modes))
    }

    fn plan_trust(
        &self,
        j: &RunnerJob,
        job_dir: &Path,
    ) -> Result<(Work, JobScopeWire, DisplayWire), Stop> {
        let pcfg = self.project(&j.project).map_err(refused_with)?;
        let paths = self.paths(&j.project).map_err(refused_with)?;
        // The baseline is what the daemon trusts, and the local tree must
        // be that same revision; otherwise the diff would be against
        // something the approver never signed.
        let baseline = match &j.trusted {
            None => None,
            Some(rec) => match self.local_trust(pcfg, &paths) {
                Some((local, tree)) if local.digest == rec.digest => {
                    if self.stands(&local) {
                        Some((local, tree))
                    } else {
                        eprintln!(
                            "shoephone-runner: trust job {}: project {} was trusted before \
                             the approval check was on; reviewing the whole tree",
                            j.id, j.project
                        );
                        None
                    }
                }
                _ => return Err(refused("baseline_mismatch")),
            },
        };
        let archive = self
            .retrying(|| self.client.archive(j.id))
            .map_err(|_| plan_failed(failure("archive_unavailable")))?;
        let unavailable = |_: io::Error| plan_failed(failure("job_dir_unavailable"));
        let candidate = job_dir.join("candidate");
        fresh_dir(&candidate).map_err(unavailable)?;
        let candidate_modes =
            tree::unpack(&archive, &candidate, &Limits::default()).map_err(refused_with)?;
        let baseline_dir = job_dir.join("baseline");
        if let Some((_, tree)) = &baseline {
            fresh_dir(&baseline_dir).map_err(unavailable)?;
            tree::copy_execution_input(tree, &paths.trusted_dir(), &baseline_dir)
                .map_err(plan_failed)?;
        }
        let request = serde_json::json!({
            "baseline_dir": baseline.as_ref().map(|_| baseline_dir.display().to_string()),
            "candidate_dir": candidate.display().to_string(),
            "project": j.project,
            "policy_version": POLICY_VERSION,
            "project_path": pcfg.path,
            "schema_file": pcfg.schema_file,
            "variables": pcfg.variables.keys().collect::<Vec<_>>(),
            "baseline_modes": baseline.as_ref().map(|(local, _)| &local.modes),
            "candidate_modes": candidate_modes,
        });
        let bytes = serde_json::to_vec(&request).expect("a JSON value serializes");
        write_atomic(&job_dir.join("request.json"), &bytes).map_err(unavailable)?;
        let owner = exec::review_owner(&self.cfg).map_err(plan_failed)?;
        exec::hand_over(job_dir, owner).map_err(plan_failed)?;
        exec::run_review_worker(&self.cfg, job_dir).map_err(plan_failed)?;

        let review: ReviewFile = read_nofollow(&job_dir.join("review.json"), MAX_REVIEW_BYTES)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .ok_or_else(|| plan_failed(failure("review_failed")))?;
        if let Some(f) = review.failure {
            return Err(refused_with(Failure {
                category: f.category,
                addresses: f.addresses,
                detail: f.detail,
                errors: Vec::new(),
            }));
        }
        let mut scope = review
            .scope
            .ok_or_else(|| plan_failed(failure("review_failed")))?;
        // The nonce is this runner's to set, never the worker's.
        scope.runner_nonce = None;

        // The worker's word is not enough: root reviews its own unpack and
        // every signed field must agree, the shown diff included.
        let incoming = paths.dir().join("incoming");
        let root = self.root_review(
            &j.project,
            pcfg,
            &paths,
            baseline.as_ref().map(|(local, _)| local),
            &archive,
            &incoming,
        );
        remove_path(&incoming);
        let inconsistent = || refused("review_inconsistent");
        let (root, _) = root.map_err(|_| inconsistent())?;
        // The approver is shown root's own warnings. The worker's list is
        // only logged; a forged one changes nothing that is sent.
        let (warnings, warnings_omitted) = display_warnings(&root.warnings);
        let display_ok = match (&review.diff, &root.diff) {
            (Some(text), Some(_)) => sha256_hex(text) == root.scope.diff,
            (None, None) => review.verify_command.as_deref() == Some(root.verify_command.as_str()),
            _ => false,
        };
        if !same_trust_scope(&scope, &root.scope) || !display_ok {
            return Err(inconsistent());
        }
        if !review.warnings.is_empty() {
            eprintln!(
                "shoephone-runner: trust job {}: {} reviewer warning(s)",
                j.id,
                review.warnings.len()
            );
        }
        let display = match review.diff {
            Some(diff) => DisplayWire {
                diff: Some(diff),
                warnings,
                warnings_omitted,
                ..DisplayWire::default()
            },
            None => DisplayWire {
                external: true,
                verify_command: review.verify_command,
                warnings,
                warnings_omitted,
                ..DisplayWire::default()
            },
        };
        if self.cfg.checks_terraform() {
            // Drawn and on disk before anyone is asked to sign it.
            let nonce = fresh_runner_nonce();
            NonceRecord::new(&paths).submit(j.id, &nonce).map_err(|e| {
                eprintln!("shoephone-runner: job {}: nonce record: {e}", j.id);
                plan_failed(failure("journal_unavailable"))
            })?;
            scope.runner_nonce = Some(nonce);
        }
        Ok((Work::Trust { archive }, JobScopeWire::Trust(scope), display))
    }

    /// Installs the approved candidate as `trusted/`, from root's own
    /// unpack and review of the archive against the trusted tree as it is
    /// now, never from the directory the review worker could write. Leaves
    /// `install.json` until the daemon has recorded it.
    fn install_trust(
        &self,
        project: &str,
        archive: &[u8],
        approved: &TrustScopeWire,
    ) -> Result<(), Failure> {
        let pcfg = self.project(project)?;
        let paths = self.paths(project)?;
        let baseline = match &approved.baseline {
            None => None,
            Some(digest) => match self.local_trust(pcfg, &paths) {
                Some((local, _)) if local.digest == *digest && self.stands(&local) => Some(local),
                _ => return Err(failure("baseline_mismatch")),
            },
        };
        let incoming = paths.dir().join("incoming");
        let next = paths.dir().join("trusted.next");
        let unavailable = |_: io::Error| failure("trust_install_failed");
        let installed = (|| {
            let (root, modes) =
                self.root_review(project, pcfg, &paths, baseline.as_ref(), archive, &incoming)?;
            if !same_trust_scope(approved, &root.scope) {
                return Err(failure("review_inconsistent"));
            }
            let tree = tree::execution_input(&incoming, &pcfg.path, &modes)?;
            fresh_dir(&next).map_err(unavailable)?;
            tree::copy_execution_input(&tree, &incoming, &next)?;

            remove_path(&prev_dir(&paths));
            remove_path(&prev_json(&paths));
            let had_old = paths.trusted_dir().exists();
            save_json(&marker_path(&paths), &InstallMarker { had_old }).map_err(unavailable)?;
            let record = Trusted {
                digest: approved.candidate.clone(),
                schema: approved.schema.clone(),
                modes: modes_of(&tree),
                verified: self.cfg.checks_terraform(),
            };
            let swapped = (|| {
                if had_old {
                    fs::rename(paths.trusted_dir(), prev_dir(&paths))?;
                    if paths.trusted_json().exists() {
                        fs::rename(paths.trusted_json(), prev_json(&paths))?;
                    }
                }
                fs::rename(&next, paths.trusted_dir())?;
                save_json(&paths.trusted_json(), &record)
            })();
            if swapped.is_err() {
                install_undo(&paths);
                return Err(failure("trust_install_failed"));
            }
            Ok(())
        })();
        remove_path(&incoming);
        remove_path(&next);
        installed
    }

    // -----------------------------------------------------------------
    // Apply

    fn plan_apply(
        &self,
        j: &RunnerJob,
        job_dir: &Path,
    ) -> Result<(Work, JobScopeWire, DisplayWire), Stop> {
        let pcfg = self.project(&j.project).map_err(refused_with)?;
        let paths = self.paths(&j.project).map_err(refused_with)?;
        // The daemon's record and the local tree must name one revision,
        // and the tree must still hash to it.
        let (local, tree) = match (&j.trusted, self.local_trust(pcfg, &paths)) {
            (Some(rec), Some((local, tree)))
                if rec.digest == local.digest && rec.schema == local.schema =>
            {
                (local, tree)
            }
            _ => return Err(refused("no_trusted_revision")),
        };
        if !self.stands(&local) {
            eprintln!(
                "shoephone-runner: apply job {}: project {} was trusted before the approval \
                 check was on; trust it again",
                j.id, j.project
            );
            return Err(refused("no_trusted_revision"));
        }
        let schema_path = under(&under(&paths.trusted_dir(), &pcfg.path), &pcfg.schema_file);
        let schema_text = fs::read(&schema_path)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .filter(|t| sha256_hex(t) == local.schema)
            .ok_or_else(|| refused("no_trusted_revision"))?;
        let parsed = schema::parse_schema(&schema_text).map_err(refused_with)?;
        let runner_vars = pcfg.variables.keys().cloned().collect();
        schema::disjoint(&parsed, &runner_vars).map_err(refused_with)?;
        let manifest = j
            .manifest
            .as_deref()
            .ok_or_else(|| refused("manifest_missing"))?;
        let canonical = schema::validate(&parsed, manifest).map_err(refused_with)?;

        let checkout = job_dir.join(exec::CHECKOUT);
        fresh_dir(&checkout).map_err(|_| plan_failed(failure("job_dir_unavailable")))?;
        tree::copy_execution_input(&tree, &paths.trusted_dir(), &checkout).map_err(plan_failed)?;
        let owner = exec::terraform_owner(&self.cfg).map_err(plan_failed)?;
        exec::hand_over(job_dir, owner).map_err(plan_failed)?;
        let context = exec::context_digest(&self.cfg, pcfg).map_err(plan_failed)?;
        let resolved = exec::resolve(&self.cfg, pcfg).map_err(plan_failed)?;
        if signal::seen() {
            return Err(Stop::Cancelled);
        }
        let job = exec::Job {
            project: &j.project,
            id: j.id,
            dir: job_dir,
            module: &pcfg.path,
        };
        // Terraform reads the canonical text, written by `exec::plan`,
        // never the agent's manifest. Between Terraform steps the job's
        // status is read again, so a kill or the daemon's planning timeout
        // stops the plan instead of running it to the end. A status that
        // cannot be read lets planning go on; the submit is refused anyway
        // if the job is over. A termination signal stops it too: a plan
        // changes nothing, so there is no need to wait for the rest of it.
        let mut still_wanted = || {
            !signal::seen()
                && match self.client.job(j.id) {
                    Ok(Some(st)) => st.state == "working",
                    Ok(None) => false,
                    Err(_) => true,
                }
        };
        let planned = exec::plan_checked(&self.cfg, &job, &canonical, &resolved, &mut still_wanted);
        drop(resolved);
        let (summary, plan, plan_sha) = match planned {
            Err(f) if f.category == "plan_cancelled" => return Err(Stop::Cancelled),
            other => other.map_err(plan_failed)?,
        };

        if summary.destructive && !j.allow_destroy {
            let addresses = summary
                .changes
                .iter()
                .filter(|(a, _)| matches!(a, Action::Delete | Action::Replace))
                .map(|(_, address)| address.clone())
                .collect();
            return Err(refused_with(Failure {
                category: "destroy_not_requested".into(),
                addresses,
                detail: None,
                errors: Vec::new(),
            }));
        }
        // Counts, the destructive flag and the address text all come from
        // this one summary, so the signed fields cannot drift apart.
        let address_text = summary
            .address_text()
            .ok_or_else(|| plan_failed(failure("plan_address_refused")))?;
        let applied: Option<Applied> = load_json(&paths.applied_json())
            .map_err(|_| plan_failed(failure("state_unreadable")))?;
        let baseline_status = match applied.as_ref().map(|a| a.status) {
            None => "none",
            Some(AppliedStatus::Applied) => "applied",
            Some(AppliedStatus::Uncertain) => "uncertain",
        };
        let baseline_text = applied.map(|a| a.manifest);
        let counts = summary.counts;
        let scope = ApplyScopeWire {
            project: j.project.clone(),
            revision: local.digest.clone(),
            schema: local.schema.clone(),
            manifest: sha256_hex(&canonical.0),
            baseline_manifest: baseline_text.as_deref().map(sha256_hex),
            baseline_status: baseline_status.to_string(),
            plan: plan_sha.clone(),
            destructive: summary.destructive,
            counts: CountsWire {
                create: counts.create,
                update: counts.update,
                replace: counts.replace,
                delete: counts.delete,
            },
            addresses: sha256_hex(&address_text),
        };
        let display = DisplayWire {
            manifest: Some(canonical.0.clone()),
            baseline_manifest: baseline_text,
            address_text: Some(address_text),
            ..DisplayWire::default()
        };
        let work = Work::Apply {
            plan,
            plan_sha,
            context,
            canonical: canonical.0,
        };
        Ok((work, JobScopeWire::Apply(scope), display))
    }

    /// Marks the baseline uncertain, keeping the last applied manifest, or
    /// `fallback` when nothing was applied before.
    fn mark_uncertain(&self, paths: &ProjectPaths, fallback: Option<&str>) -> Result<(), String> {
        let previous: Option<Applied> = load_json(&paths.applied_json())?;
        let manifest = match (previous, fallback) {
            (Some(p), _) => p.manifest,
            (None, Some(f)) => f.to_string(),
            (None, None) => return Ok(()),
        };
        save_json(
            &paths.applied_json(),
            &Applied {
                manifest,
                status: AppliedStatus::Uncertain,
            },
        )
        .map_err(|e| e.to_string())
    }

    // -----------------------------------------------------------------
    // After the claim

    /// Acts on a claimed job and reports how it ended. `claimed` is what
    /// the claim returned (absent when its reply was lost); its scope must
    /// be the whole scope this runner submitted.
    fn execute(&mut self, p: Pending, claimed: Option<ClaimReply>) -> Result<(), String> {
        if matches!(p.work, Work::Recipe { .. }) {
            return self.start_recipe(p, claimed);
        }
        // Before the daemon's own scope is compared: what it says counts
        // for nothing until a listed device's signature has been seen.
        let approved = if self.cfg.checks_terraform() {
            let approval = claimed.as_ref().and_then(|c| c.approval.as_ref());
            self.recipe_ctx()
                .verify_terraform(&p, self.recipe_ctx().age(&p), approval)
        } else {
            Ok(())
        };
        let same = claimed
            .as_ref()
            .is_none_or(|c| same_scope(&c.scope, &p.scope));
        let (result, f, install) = if let Err(f) = approved {
            if let (Ok(pcfg), Work::Apply { .. }) = (self.project(&p.project), &p.work) {
                exec::discard_plan(
                    &self.cfg,
                    &exec::Job {
                        project: &p.project,
                        id: p.id,
                        dir: &p.job_dir,
                        module: &pcfg.path,
                    },
                );
            }
            ("apply_failed", Some(f), false)
        } else if !same {
            ("apply_failed", Some(failure("scope_mismatch")), false)
        } else {
            match (&p.work, &p.scope) {
                (Work::Trust { archive }, JobScopeWire::Trust(approved)) => {
                    match self.install_trust(&p.project, archive, approved) {
                        Ok(()) => ("trusted", None, true),
                        Err(f) => ("apply_failed", Some(f), false),
                    }
                }
                (
                    Work::Apply {
                        plan,
                        plan_sha,
                        context,
                        canonical,
                    },
                    JobScopeWire::Apply(_),
                ) => {
                    let (r, f) = self.apply_claimed(&p, plan, plan_sha, context, canonical);
                    (r, f, false)
                }
                _ => ("apply_failed", Some(failure("scope_mismatch")), false),
            }
        };
        self.cleanup(&p.project, p.id);
        self.report(&p.project, p.id, result, f, install)
    }

    // -----------------------------------------------------------------
    // Recipes

    /// Checks a recipe request and builds what the approver signs and
    /// reads. The agent's parameters are hostile text: every value is
    /// checked against this runner's own definition of the recipe, never
    /// against the daemon's copy of the catalog. Nothing is run and no
    /// secret is resolved here.
    fn plan_recipe(
        &self,
        j: &RunnerJob,
        job_dir: &Path,
    ) -> Result<(Work, JobScopeWire, DisplayWire), Stop> {
        let recipe = self
            .recipes
            .get(&j.project)
            .ok_or_else(|| refused("unknown_recipe"))?;
        // With no device listed no approval could ever be verified, so the
        // job ends here, before anyone is asked to approve it.
        if self.approvers.is_empty() {
            return Err(plan_failed(failure("no_approver_keys")));
        }
        let given = parse_params(j.params.as_deref().unwrap_or("")).map_err(recipe_stop)?;
        // The command runs in the job directory as the recipe's user.
        let owner = exec::recipe_owner(recipe).map_err(|f| plan_failed(category_only(&f)))?;
        // A recipe with a source: the head of its branch is fetched now,
        // on this thread, and that commit's tree exported into the job
        // directory. The digest of what was exported goes into the scope,
        // so the approver signs this tree and no later push changes what
        // runs. The parameters are checked first, so a request that would
        // be refused anyway costs no fetch; and a fetch or an export that
        // fails ends the job `refused`, before anyone is asked. A recipe
        // with no source does none of this and starts no git.
        let pinned = match recipe.source() {
            None => None,
            Some(source) => {
                recipe.render(&given).map_err(recipe_stop)?;
                let limits = exec::SourceLimits::with_fetch_timeout(recipe.fetch_timeout());
                let pinned = exec::fetch_source(
                    &self.cfg,
                    &source.remote,
                    &source.branch,
                    job_dir,
                    owner.map(|(_, gid)| gid),
                    &limits,
                )
                .map_err(|f| {
                    eprintln!(
                        "shoephone-runner: job {}: the source of recipe {} was not fetched: {}",
                        j.id,
                        recipe.name(),
                        f.category
                    );
                    refused_with(category_only(&f))
                })?;
                // A fetch can take minutes. If the daemon ended the job
                // meanwhile (a kill, or its limit on planning), nothing is
                // submitted for it. A status that cannot be read lets the
                // submit go on; it is refused anyway if the job is over.
                let wanted = match self.client.job(j.id) {
                    Ok(Some(st)) => st.state == "working",
                    Ok(None) => false,
                    Err(_) => true,
                };
                if !wanted {
                    return Err(Stop::Cancelled);
                }
                Some(pinned)
            }
        };
        let prepared = recipe
            .prepare_at(
                &given,
                fresh_runner_nonce(),
                pinned.as_ref().map(|p| p.tree.clone()),
            )
            .map_err(recipe_stop)?;
        // What the recipe's user is given. With no source: the job
        // directory, empty, as before. With one: only an empty `work`
        // directory inside it. The job directory and the tree in it stay
        // root's, so the user can read the tree and can neither change it
        // nor put something else where it is.
        let own = match &pinned {
            None => job_dir.to_path_buf(),
            Some(_) => {
                let work = job_dir.join(exec::WORK_DIR);
                DirBuilder::new()
                    .mode(0o700)
                    .create(&work)
                    .map_err(|_| plan_failed(failure("job_dir_unavailable")))?;
                work
            }
        };
        exec::give(&own, owner).map_err(|f| plan_failed(category_only(&f)))?;
        let context = exec::recipe_context_digest(&self.cfg, recipe)
            .map_err(|f| plan_failed(category_only(&f)))?;
        // The runner nonce is recorded for this job before the scope leaves
        // the runner; only this job can spend it, once (`verify_approval`).
        nonce_record(&self.cfg.state_dir, &j.project, j.id)
            .and_then(|record| {
                record
                    .submit(j.id, &prepared.scope.runner_nonce)
                    .map_err(|e| e.to_string())
            })
            .map_err(|e| {
                eprintln!("shoephone-runner: nonce record for job {}: {e}", j.id);
                plan_failed(failure("journal_unavailable"))
            })?;
        let scope = RecipeScopeWire {
            recipe: prepared.scope.recipe,
            definition: prepared.scope.definition,
            args: prepared.scope.args,
            tree: prepared.scope.tree,
            runner_nonce: prepared.scope.runner_nonce,
        };
        let display = DisplayWire {
            recipe: Some(RecipeDisplay {
                description: recipe.description().to_string(),
                args: prepared.args.clone(),
                secrets: recipe.secret_names(),
                source: pinned.map(|p| SourceDisplay {
                    commit: p.commit,
                    subject: p.subject,
                }),
            }),
            ..DisplayWire::default()
        };
        let work = Work::Recipe {
            args: prepared.args,
            context,
        };
        Ok((work, JobScopeWire::Recipe(scope), display))
    }

    /// Starts a claimed recipe job on a worker thread of its own and
    /// returns at once; the loop goes on polling while it runs. `claimed`
    /// is what the claim returned (absent when its reply was lost); the
    /// worker checks that its scope is the whole scope this runner
    /// submitted and that its approval verifies, and runs nothing
    /// otherwise. How the run ended is picked up by [`Runner::collect`].
    fn start_recipe(&mut self, p: Pending, claimed: Option<ClaimReply>) -> Result<(), String> {
        let ctx = self.recipe_ctx();
        #[cfg(any(test, feature = "test-hooks"))]
        {
            self.test_panic = None;
        }
        let (id, recipe) = (p.id, p.project.clone());
        let worker = std::thread::Builder::new()
            .name(format!("recipe-{id}"))
            .spawn(move || ctx.run_claimed(&p, claimed));
        match worker {
            Ok(handle) => {
                self.running.push(Running { id, recipe, handle });
                Ok(())
            }
            Err(e) => {
                // No thread, so nothing was checked or run. The job is
                // claimed, and ends here as a failed run.
                eprintln!("shoephone-runner: job {id}: no worker thread could be started: {e}");
                self.cleanup(&recipe, id);
                self.report_recipe(
                    &recipe,
                    id,
                    "recipe_failed",
                    Some(failure("worker_unavailable")),
                    None,
                )
            }
        }
    }

    /// Takes in every worker that has ended: its job directory is removed
    /// and its result queued and journaled, to be sent by
    /// [`Runner::deliver`]. A worker that panicked is reported as that
    /// job's failure, by what its journal says it had reached: a failed run
    /// that ran nothing, or, once the start was journaled, an unknown
    /// outcome. Never waits: a worker still running is left alone.
    fn collect(&mut self) {
        let mut i = 0;
        while i < self.running.len() {
            if !self.running[i].handle.is_finished() {
                i += 1;
                continue;
            }
            let Running { id, recipe, handle } = self.running.remove(i);
            let (result, f, run) = match handle.join() {
                Ok(outcome) => recipe_report(&outcome),
                Err(_) => {
                    eprintln!(
                        "shoephone-runner: job {id} of recipe {}: its worker thread panicked",
                        recipe.escape_debug()
                    );
                    let open = ProjectPaths::for_recipe_job(&self.cfg.state_dir, &recipe, id)
                        .ok()
                        .and_then(|paths| Journal::new(&paths).unfinished().ok().flatten());
                    // An unreadable journal may hide a started command.
                    let open = open.unwrap_or(Unfinished::Applying { job: id });
                    let (result, f) = open_recipe_result(&open, "worker_panicked");
                    (result, f, None)
                }
            };
            self.cleanup(&recipe, id);
            let mut unreported = Unreported {
                project: recipe.clone(),
                body: FinishBody {
                    id,
                    result: result.to_string(),
                    failure: f.as_ref().map(view),
                    project: Some(recipe.clone()),
                    run,
                },
                install: false,
                journaled: false,
                record: Record::RecipeJob,
            };
            self.journal_now(&mut unreported);
            self.unreported.push(unreported);
        }
    }

    /// Stops taking work and waits for the recipes that are running to
    /// end, each within its own timeout, sending each result as it comes.
    /// Nothing is polled, planned or claimed here. A result the daemon
    /// cannot take now stays in its journal and is sent at the next start.
    /// A job this runner had submitted and not claimed is dropped, as at
    /// any restart: if it is approved later, the next start claims it and
    /// reports it failed with nothing run.
    pub fn drain(&mut self) {
        let mut said = false;
        loop {
            self.collect();
            if let Err(e) = self.deliver()
                && !said
            {
                eprintln!("shoephone-runner: {e}; results stay journaled for the next start");
                said = true;
            }
            if self.running.is_empty() {
                break;
            }
            std::thread::sleep(WATCH_INTERVAL);
        }
    }

    // -----------------------------------------------------------------
    // Apply, after the claim

    /// Re-checks the local trust and the pinned context, then applies under
    /// the journal.
    /// Returns the finish result and its failure.
    fn apply_claimed(
        &self,
        p: &Pending,
        plan: &Path,
        plan_sha: &str,
        context: &str,
        canonical: &str,
    ) -> (&'static str, Option<Failure>) {
        let (Ok(pcfg), Ok(paths)) = (self.project(&p.project), self.paths(&p.project)) else {
            return ("apply_failed", Some(failure("unknown_project")));
        };
        let job = exec::Job {
            project: &p.project,
            id: p.id,
            dir: &p.job_dir,
            module: &pcfg.path,
        };
        // Nothing has run yet: a changed context or trust ends the job as
        // `apply_failed` (the only failure `finish` takes from Claimed),
        // with the baseline untouched. The local trusted tree must still be
        // the revision and schema the approver signed.
        let JobScopeWire::Apply(approved) = &p.scope else {
            exec::discard_plan(&self.cfg, &job);
            return ("apply_failed", Some(failure("scope_mismatch")));
        };
        let still_trusted = self.local_trust(pcfg, &paths).is_some_and(|(local, _)| {
            self.stands(&local)
                && local.digest == approved.revision
                && local.schema == approved.schema
        });
        if !still_trusted {
            exec::discard_plan(&self.cfg, &job);
            return ("apply_failed", Some(failure("untrusted")));
        }
        if let Err(f) = exec::check_context(&self.cfg, pcfg, context) {
            exec::discard_plan(&self.cfg, &job);
            return ("apply_failed", Some(f));
        }
        let resolved = match exec::resolve(&self.cfg, pcfg) {
            Ok(r) => r,
            Err(f) => {
                exec::discard_plan(&self.cfg, &job);
                return ("apply_failed", Some(f));
            }
        };
        // Before Terraform starts the baseline becomes uncertain; only a
        // clean apply makes it `applied` again, so a crash in between
        // leaves it uncertain.
        if self.mark_uncertain(&paths, Some(canonical)).is_err() {
            exec::discard_plan(&self.cfg, &job);
            return ("apply_failed", Some(failure("state_write_failed")));
        }
        let journal = Journal::new(&paths);
        let outcome = exec::apply(&self.cfg, &job, plan, plan_sha, &resolved, &journal);
        drop(resolved);
        if outcome.is_ok() {
            let applied = Applied {
                manifest: canonical.to_string(),
                status: AppliedStatus::Applied,
            };
            if let Err(e) = save_json(&paths.applied_json(), &applied) {
                eprintln!("shoephone-runner: applied.json for job {}: {e}", p.id);
            }
        }
        // The same mapping exec journaled, so a re-send says the same.
        exec::finish_result(&outcome)
    }
}

impl RecipeCtx {
    /// What a worker thread does with a claimed recipe job, start to end.
    /// `claimed` is what the claim returned (absent when its reply was
    /// lost); its scope must be the whole scope this runner submitted, and
    /// its approval must verify. A claim whose reply was lost has no
    /// approval to check, so nothing runs for it.
    fn run_claimed(
        &self,
        p: &Pending,
        claimed: Option<ClaimReply>,
    ) -> Result<exec::RecipeRun, Failure> {
        #[cfg(any(test, feature = "test-hooks"))]
        if self.test_panic == Some(TestPanic::BeforeStart) {
            panic!("injected by a test, before anything was checked");
        }
        let same = claimed
            .as_ref()
            .is_none_or(|c| same_scope(&c.scope, &p.scope));
        if !same {
            return Err(failure("scope_mismatch"));
        }
        let approval = claimed.and_then(|c| c.approval);
        self.run_claimed_recipe(p, approval.as_ref())
    }

    /// How long ago `p`'s scope was submitted: by the monotonic clock, and
    /// by the wall clock, which is `None` when it now reads earlier than
    /// it did at the submit.
    fn age(&self, p: &Pending) -> (Duration, Option<Duration>) {
        let monotonic = p.submitted.elapsed();
        let now = SystemTime::now();
        let wall = now.duration_since(p.submitted_wall).ok();
        #[cfg(any(test, feature = "test-hooks"))]
        let (monotonic, wall) = {
            // The shifted reading can add age or show a step backward. A
            // step back smaller than the real age would read as a younger
            // job, so the real age is the floor.
            let shifted = (now + self.test_clocks.wall - self.test_clocks.wall_back)
                .duration_since(p.submitted_wall)
                .ok();
            let wall = match (wall, shifted) {
                (Some(real), Some(shifted)) => Some(real.max(shifted)),
                _ => None,
            };
            (monotonic + self.test_clocks.monotonic, wall)
        };
        (monotonic, wall)
    }

    /// The part of the check every kind of job shares: the answer came
    /// within the runner's own time limit (`age` is how long ago the scope
    /// was submitted, by the monotonic clock and by the wall clock; see
    /// [`RecipeCtx::age`]), and a listed device signed exactly `signed`.
    /// The daemon's word that the job is approved counts for nothing here.
    /// Every refusal is `approval_unverified`, with the reason in the
    /// runner's own log and not sent to the daemon.
    fn check_approval(
        &self,
        id: u64,
        age: (Duration, Option<Duration>),
        signed: Signed<'_>,
        approval: Option<&ApprovalWire>,
    ) -> Result<(), Failure> {
        // The daemon decides when a claim's answer arrives; the runner
        // decides how late is too late, on its own clock.
        let (monotonic, wall) = age;
        if self.approvers.too_old(monotonic, wall) {
            eprintln!(
                "shoephone-runner: job {id}: the scope was submitted {} s ago by the monotonic \
                 clock and {} by the wall clock",
                monotonic.as_secs(),
                wall.map_or_else(
                    || "before now could be measured (it went backwards)".to_string(),
                    |w| format!("{} s ago", w.as_secs())
                )
            );
            return Err(unverified(id, Unverified::TooOld));
        }
        let device = self
            .approvers
            .verify(signed, approval)
            .map_err(|why| unverified(id, why))?;
        eprintln!("shoephone-runner: job {id}: approval by device {device:?} verified");
        Ok(())
    }

    /// [`RecipeCtx::check_approval`] over the recipe scope this runner
    /// submitted, and then the job's nonce spent, so that the same approval
    /// handed over again, for this job or another, finds it used. A nonce
    /// record that cannot be read or written is `journal_unavailable`.
    /// Nothing runs after either refusal.
    fn verify_approval(
        &self,
        id: u64,
        age: (Duration, Option<Duration>),
        submitted: &RecipeScopeWire,
        approval: Option<&ApprovalWire>,
    ) -> Result<(), Failure> {
        let scope = RecipeScope {
            recipe: submitted.recipe.clone(),
            definition: submitted.definition.clone(),
            args: submitted.args.clone(),
            tree: submitted.tree.clone(),
            runner_nonce: submitted.runner_nonce.clone(),
        };
        self.check_approval(id, age, Signed::Recipe(&scope), approval)?;
        let record = nonce_record(&self.cfg.state_dir, &submitted.recipe, id)
            .map_err(|e| unrecorded(id, &e))?;
        spent(id, record.spend(id, &submitted.runner_nonce))
    }

    /// The same check for a trust or an apply, over the scope this runner
    /// submitted for `p`: a trust spends its runner nonce, an apply its
    /// saved plan, before anything is trusted or applied.
    fn verify_terraform(
        &self,
        p: &Pending,
        age: (Duration, Option<Duration>),
        approval: Option<&ApprovalWire>,
    ) -> Result<(), Failure> {
        let paths =
            ProjectPaths::new(&self.cfg.state_dir, &p.project).map_err(|e| unrecorded(p.id, &e))?;
        match &p.scope {
            JobScopeWire::Trust(submitted) => {
                let scope = submitted.to_scope();
                self.check_approval(p.id, age, Signed::Trust(&scope), approval)?;
                let Some(nonce) = &scope.runner_nonce else {
                    return Err(unverified(p.id, Unverified::NonceSpent));
                };
                spent(p.id, NonceRecord::new(&paths).spend(p.id, nonce))
            }
            JobScopeWire::Apply(submitted) => {
                let scope = submitted
                    .to_scope()
                    .ok_or_else(|| unverified(p.id, Unverified::Malformed))?;
                self.check_approval(p.id, age, Signed::Apply(&scope), approval)?;
                spent(p.id, UsedPlans::new(&paths).spend(&scope.plan))
            }
            JobScopeWire::Recipe(_) => Err(unverified(p.id, Unverified::Malformed)),
        }
    }

    /// Everything between the claim and the command's end. In order: a
    /// device this runner lists signed the submitted scope, runner nonce
    /// included, and that nonce is spent; the claimed scope still names
    /// this recipe and these arguments; the recipe's definition, with its
    /// program file as it is now, still has the digest the approver signed;
    /// the pinned context is unchanged. Only then are the secrets resolved,
    /// the start journaled, and the command run. `Err` means nothing was
    /// started. Runs on the job's worker thread; everything it writes is in
    /// this job's own state directory, job directory and log.
    fn run_claimed_recipe(
        &self,
        p: &Pending,
        approval: Option<&ApprovalWire>,
    ) -> Result<exec::RecipeRun, Failure> {
        let (Work::Recipe { args, context }, JobScopeWire::Recipe(approved)) = (&p.work, &p.scope)
        else {
            return Err(failure("scope_mismatch"));
        };
        self.verify_approval(p.id, self.age(p), approved, approval)?;
        let recipe = self
            .recipes
            .get(&p.project)
            .ok_or_else(|| failure("unknown_recipe"))?;
        if approved.recipe != recipe.name()
            || approved.tree.is_some() != recipe.source().is_some()
            || args_digest(args) != approved.args
        {
            return Err(failure("scope_mismatch"));
        }
        // A recipe with a source runs in the tree that was exported into
        // its job directory at the submit. The tree has been root's since
        // then, readable by the recipe's user and writable by nobody else,
        // and it is hashed again here all the same, before any secret is
        // resolved: it must still have the digest the approver signed. The
        // branch is not fetched again: what runs is the tree that was
        // signed, whatever has been pushed since.
        let tree_dir = match &approved.tree {
            None => None,
            Some(signed) => {
                let now = exec::source_tree_digest(&p.job_dir);
                if now.as_ref().ok() != Some(signed) {
                    eprintln!(
                        "shoephone-runner: job {}: not run: the source tree in its job \
                         directory is not the tree that was approved",
                        p.id
                    );
                    return Err(failure("source_tree_changed"));
                }
                Some(p.job_dir.join(exec::TREE_DIR))
            }
        };
        // The definition is hashed again here, before any secret is
        // resolved, and once more by the executor over the very bytes it
        // runs. A recipe or a program changed since the approver signed
        // runs nothing.
        if recipe.definition_digest()? != approved.definition {
            return Err(failure("recipe_changed"));
        }
        exec::check_recipe_context(&self.cfg, recipe, context)?;
        let resolved = exec::resolve_recipe(&self.cfg, recipe)?;
        // From here a restart cannot know whether the command ran.
        let journal = ProjectPaths::for_recipe_job(&self.cfg.state_dir, &p.project, p.id)
            .map(|paths| Journal::new(&paths))
            .map_err(|_| failure("journal_unavailable"))?;
        journal
            .begin_recipe(p.id)
            .map_err(|_| failure("journal_unavailable"))?;
        #[cfg(any(test, feature = "test-hooks"))]
        if self.test_panic == Some(TestPanic::AfterStart) {
            panic!("injected by a test, after the start was journaled");
        }
        // With a source tree the command runs in the tree, read-only, and
        // the directory it can write is `work`; without one both are the
        // job directory, as before.
        let own = match &tree_dir {
            None => p.job_dir.clone(),
            Some(_) => p.job_dir.join(exec::WORK_DIR),
        };
        let job = exec::RecipeJob {
            id: p.id,
            dir: &own,
        };
        let outcome = match &tree_dir {
            None => exec::run_recipe(
                &self.cfg,
                recipe,
                &job,
                args,
                &approved.definition,
                &resolved,
            ),
            Some(tree) => exec::run_recipe_in_tree(
                &self.cfg,
                recipe,
                &job,
                tree,
                args,
                &approved.definition,
                &resolved,
            ),
        };
        drop(resolved);
        outcome
    }
}

/// How long to wait after a pass: `interval` when it went well, else twice
/// the wait after the failure before it, up to [`MAX_BACKOFF`].
fn next_wait(ok: bool, interval: Duration, backoff: &mut Duration) -> Duration {
    if ok {
        *backoff = RETRY_INTERVAL;
        return interval;
    }
    *backoff = (*backoff * 2).min(MAX_BACKOFF);
    *backoff
}

/// Waits `delay` between passes. The wait ends early when a termination
/// signal has arrived, or when a recipe's worker has ended, so that its
/// result is sent without waiting out the interval.
fn pause(runner: &Runner, delay: Duration) {
    let until = Instant::now() + delay;
    loop {
        let left = until.saturating_duration_since(Instant::now());
        let ended = runner.running.iter().any(|r| r.handle.is_finished());
        if left.is_zero() || signal::seen() || ended {
            return;
        }
        std::thread::sleep(left.min(WATCH_INTERVAL));
    }
}

/// Says so, loudly, when a stop leaves recipe jobs open on disk: a result
/// the daemon could not be given, a claim not yet reported, or a scope
/// submitted and not claimed. This runner deals with each at its next
/// start. A runner from before several recipes ran at once would not: it
/// does not read `jobs/`. Records that could not be read are said too. The
/// exit status is not changed by it. No such line is not proof that
/// nothing is open; the directories are.
fn warn_of_open_recipe_jobs(runner: &Runner) {
    if let Some(warning) = open_records_warning(runner.open_recipe_jobs()) {
        eprintln!("{warning}");
    }
}

/// `shoephone-runner run`. Returns when it cannot start, or after a
/// termination signal (`SIGTERM` or `SIGINT`): it finishes the job step the
/// loop is in (a Terraform apply runs to its end, and its result is sent),
/// stops taking work, waits for the recipes that are running, each within
/// its own timeout, sends their results and exits 0. A second signal ends
/// the process at once (see [`signal`]); whatever was still running is
/// reported as an unknown outcome at the next start, from its journal.
pub fn run(cfg: RunnerConfig) -> ExitCode {
    let mut runner = match Runner::new(cfg) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("shoephone-runner: {e}");
            return Status::Precondition.into();
        }
    };
    signal::install();
    let checked = if runner.cfg.checks_terraform() {
        "required"
    } else {
        "off"
    };
    eprintln!("shoephone-runner: Terraform approval check: {checked}");
    for (handle, fingerprint) in runner.approvers.fingerprints() {
        eprintln!("shoephone-runner: approver {handle} fingerprint {fingerprint}");
    }
    let mut delay = RETRY_INTERVAL;
    loop {
        match runner.startup() {
            Ok(()) => break,
            Err(StartupError::Fatal(e)) => {
                eprintln!("shoephone-runner: {e}");
                return Status::Precondition.into();
            }
            Err(StartupError::Retry(e)) => {
                eprintln!("shoephone-runner: {e}; retrying in {}s", delay.as_secs());
                pause(&runner, delay);
                if signal::seen() {
                    // Nothing is running yet; what is unreported stays in
                    // its journal for the next start.
                    warn_of_open_recipe_jobs(&runner);
                    eprintln!("shoephone-runner: stopped by a signal before it had started");
                    return Status::Ok.into();
                }
                delay = (delay * 2).min(MAX_BACKOFF);
            }
        }
    }
    let interval = Duration::from_secs(runner.cfg.poll_seconds.into());
    let mut backoff = RETRY_INTERVAL;
    while !signal::seen() {
        let stepped = runner.step();
        let delay = next_wait(stepped.is_ok(), interval, &mut backoff);
        if let Err(e) = stepped {
            eprintln!("shoephone-runner: {e}; next poll in {}s", delay.as_secs());
        }
        pause(&runner, delay);
    }
    eprintln!(
        "shoephone-runner: stopping on a signal: no new work is taken; waiting for {} running \
         recipe(s), each within its own timeout; a second signal exits at once",
        runner.running_recipes()
    );
    runner.drain();
    warn_of_open_recipe_jobs(&runner);
    eprintln!("shoephone-runner: stopped");
    Status::Ok.into()
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_longer_poll_interval_leaves_the_back_off_as_it_was() {
        let (mut backoff, interval) = (super::RETRY_INTERVAL, Duration::from_secs(20));
        let mut wait = |ok| super::next_wait(ok, interval, &mut backoff).as_secs();
        assert_eq!(wait(true), 20);
        assert_eq!([wait(false), wait(false), wait(false)], [4, 8, 16]);
        assert_eq!([wait(false), wait(false)], [30, 30]);
        assert_eq!(wait(true), 20);
        assert_eq!(wait(false), 4);
    }

    use super::*;

    fn provisioner(file: &str, line: u32) -> Warning {
        Warning::Provisioner {
            file: file.into(),
            line,
        }
    }

    #[test]
    fn display_warnings_cut_at_the_limit_and_count_the_rest() {
        let many: Vec<Warning> = (0..250).map(|i| provisioner("a.tf", i)).collect();
        let (sent, omitted) = display_warnings(&many);
        assert_eq!((sent.len(), omitted), (200, 50));
        assert_eq!(sent[0].line, 0);
        assert_eq!(sent[199].line, 199);
    }

    #[test]
    fn display_warnings_collapse_duplicates_and_sort() {
        let same: Vec<Warning> = (0..200).map(|_| provisioner("a.tf", 1)).collect();
        assert_eq!(
            display_warnings(&same),
            (vec![provisioner("a.tf", 1).view()], 0)
        );
        let mixed = [
            provisioner("b.tf", 1),
            provisioner("a.tf", 9),
            provisioner("a.tf", 2),
        ];
        let (sent, omitted) = display_warnings(&mixed);
        let order: Vec<_> = sent.iter().map(|w| (w.file.as_str(), w.line)).collect();
        assert_eq!(order, [("a.tf", 2), ("a.tf", 9), ("b.tf", 1)]);
        assert_eq!(omitted, 0);
    }

    fn recipe_run(
        exit_status: Option<i32>,
        timed_out: bool,
        fields: &[(&str, &str)],
    ) -> exec::RecipeRun {
        exec::RecipeRun {
            exit_status,
            timed_out,
            duration: Duration::from_millis(1234),
            result: fields
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    #[test]
    fn a_recipe_report_is_in_the_form_the_daemon_takes() {
        // A run that exited 0: `ran`, with its fields.
        let ok = Ok(recipe_run(Some(0), false, &[("record_id", "abc123")]));
        let (result, f, run) = recipe_report(&ok);
        assert_eq!((result, f), ("ran", None));
        let run = run.unwrap();
        assert_eq!((run.exit_status, run.duration_ms), (Some(0), 1234));
        assert_eq!(run.fields["record_id"], "abc123");

        // A field the daemon would refuse (a value with a no-break space, a
        // name that is not plain) is left out, so the finish is accepted.
        let odd = Ok(recipe_run(
            Some(0),
            false,
            &[
                ("good", "v"),
                ("note", "a\u{a0}b"),
                ("Bad-Name", "v"),
                ("long", &"x".repeat(257)),
            ],
        ));
        let (_, _, run) = recipe_report(&odd);
        assert_eq!(run.unwrap().fields.keys().collect::<Vec<_>>(), ["good"]);
        let many: Vec<(String, String)> = (0..20)
            .map(|i| (format!("f{i:02}"), "v".to_string()))
            .collect();
        let many: Vec<(&str, &str)> = many.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let (_, _, run) = recipe_report(&Ok(recipe_run(Some(0), false, &many)));
        assert_eq!(run.unwrap().fields.len(), MAX_RUN_FIELDS);

        // A run that failed: its status as the detail, and no field even if
        // the executor had left one.
        let (result, f, run) = recipe_report(&Ok(recipe_run(Some(7), false, &[("id", "x")])));
        let f = f.unwrap();
        assert_eq!(result, "recipe_failed");
        assert_eq!(
            (f.category.as_str(), f.detail.as_deref()),
            ("exit_status", Some("7"))
        );
        assert!(f.addresses.is_empty());
        let run = run.unwrap();
        assert_eq!(run.exit_status, Some(7));
        assert!(run.fields.is_empty());
        let (result, f, run) = recipe_report(&Ok(recipe_run(None, true, &[])));
        assert_eq!(
            (result, f.unwrap().category.as_str()),
            ("recipe_failed", "timeout")
        );
        assert_eq!(run.unwrap().exit_status, None);

        // Nothing was started: the category alone, whatever else the
        // refusal carried, and no run report.
        let refusal = Err(Failure {
            category: "param_constraint".into(),
            addresses: vec!["name".into()],
            detail: Some("free text".into()),
            errors: Vec::new(),
        });
        let (result, f, run) = recipe_report(&refusal);
        assert_eq!(result, "recipe_failed");
        assert_eq!(f, Some(failure("param_constraint")));
        assert_eq!(run, None);
    }

    #[test]
    fn a_recipe_refusal_names_parameters_only_and_says_which_side_was_at_fault() {
        let named = Failure {
            category: "param_constraint".into(),
            addresses: vec!["name".into()],
            detail: Some("free text".into()),
            errors: Vec::new(),
        };
        assert!(matches!(
            recipe_stop(named),
            Stop::Refuse("refused", f) if f.addresses == ["name"] && f.detail.is_none()
        ));
        // Anything that is not a plain parameter name is not sent.
        let odd = Failure {
            category: "param_unknown".into(),
            addresses: vec!["Not A Name".into()],
            detail: None,
            errors: Vec::new(),
        };
        assert!(matches!(recipe_stop(odd), Stop::Refuse("refused", f) if f.addresses.is_empty()));
        for (category, result) in [
            ("params_malformed", "refused"),
            ("param_not_ascii", "refused"),
            ("unknown_recipe", "refused"),
            ("recipe_tree_missing", "plan_failed"),
            ("recipe_program_unreadable", "plan_failed"),
            ("sandbox_unavailable", "plan_failed"),
        ] {
            assert!(
                matches!(recipe_stop(failure(category)), Stop::Refuse(r, _) if r == result),
                "{category}"
            );
        }
    }

    /// What a stand-in daemon was sent: each request's path and body.
    type Seen = Arc<std::sync::Mutex<Vec<(String, String)>>>;

    /// A runner with no projects and no recipes, pointed at a stand-in
    /// daemon that notes every request and answers 200. A read of a job's
    /// status (`GET /api/job/<id>`) is answered with that job in
    /// `job_state`; anything else with `{}`.
    fn runner_and_double(job_state: &'static str) -> (Runner, Seen, tempfile::TempDir) {
        use std::io::{BufRead, BufReader, Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen: Seen = Arc::default();
        let noted = seen.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let path = line.split(' ').nth(1).unwrap_or_default().to_string();
                let mut length = 0;
                loop {
                    let mut header = String::new();
                    reader.read_line(&mut header).unwrap();
                    let header = header.trim().to_ascii_lowercase();
                    if header.is_empty() {
                        break;
                    }
                    if let Some(n) = header.strip_prefix("content-length:") {
                        length = n.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let answer = match path.strip_prefix("/api/job/") {
                    Some(id) => format!(
                        r#"{{"id":{id},"project":"rotate-logs","kind":"recipe","state":"{job_state}"}}"#
                    ),
                    None => "{}".to_string(),
                };
                noted
                    .lock()
                    .unwrap()
                    .push((path, String::from_utf8(body).unwrap()));
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{answer}",
                    answer.len()
                )
                .unwrap();
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("runner.key");
        PrivateKey::random(&mut ssh_key::rand_core::OsRng, ssh_key::Algorithm::Ed25519)
            .unwrap()
            .write_openssh_file(&key, ssh_key::LineEnding::LF)
            .unwrap();
        let cfg = RunnerConfig {
            name: "runner-1".into(),
            daemon: url,
            key,
            state_dir: dir.path().join("state"),
            log_dir: dir.path().join("logs"),
            log_days: 30,
            terraform: "/usr/bin/false".into(),
            plugin_dir: dir.path().join("plugins"),
            bwrap: "/usr/bin/bwrap".into(),
            git: "/usr/bin/git".into(),
            review_user: "shoephone-review".into(),
            terraform_user: "shoephone-terraform".into(),
            secret_command: vec!["/usr/bin/false".into()],
            secret_env: Vec::new(),
            terraform_timeout_minutes: 1,
            max_running_recipes: 4,
            poll_seconds: 2,
            projects: BTreeMap::new(),
            recipes: BTreeMap::new(),
            approval: None,
            approvers: BTreeMap::new(),
        };
        (Runner::new(cfg).unwrap(), seen, dir)
    }

    /// A job this runner has submitted and not claimed: a trust, or a
    /// recipe job of `rotate-logs`.
    fn waiting(id: u64, recipe: bool) -> Pending {
        waiting_as(id, recipe, if recipe { "rotate-logs" } else { "web" })
    }

    /// [`waiting`], under the name `project`.
    fn waiting_as(id: u64, recipe: bool, project: &str) -> Pending {
        Pending {
            id,
            project: project.into(),
            job_dir: PathBuf::from("/nonexistent/none"),
            scope: JobScopeWire::Recipe(RecipeScopeWire {
                recipe: "rotate-logs".into(),
                definition: "0".repeat(64),
                args: "0".repeat(64),
                tree: None,
                runner_nonce: "0".repeat(64),
            }),
            work: if recipe {
                Work::Recipe {
                    args: Vec::new(),
                    context: String::new(),
                }
            } else {
                Work::Trust {
                    archive: Vec::new(),
                }
            },
            submitted: Instant::now(),
            submitted_wall: SystemTime::now(),
            approved: false,
        }
    }

    fn handed_out(id: u64, kind: &str) -> RunnerJob {
        serde_json::from_value(serde_json::json!({
            "id": id, "project": "web", "kind": kind, "state": "working",
            "allow_destroy": false,
        }))
        .unwrap()
    }

    #[test]
    fn a_runner_holding_too_many_submitted_jobs_refuses_new_work_and_plans_nothing() {
        let (mut runner, seen, _dir) = runner_and_double("waiting");
        for id in 1..=MAX_PENDING as u64 {
            runner.pending.insert(id, waiting(id, false));
        }
        runner.on_work(handed_out(99, "trust")).unwrap();
        let requests = seen.lock().unwrap().clone();
        assert_eq!(requests.len(), 1, "{requests:?}");
        assert_eq!(requests[0].0, "/api/runner/refuse");
        let refusal: serde_json::Value = serde_json::from_str(&requests[0].1).unwrap();
        assert_eq!(
            (
                &refusal["id"],
                &refusal["result"],
                &refusal["failure"]["category"]
            ),
            (
                &serde_json::json!(99),
                &serde_json::json!("plan_failed"),
                &serde_json::json!("runner_busy")
            )
        );
        assert_eq!(runner.pending.len(), MAX_PENDING, "nothing was added");
        assert!(
            !runner.job_dir(99).exists(),
            "and no job directory was made"
        );

        // One fewer, and the same job is planned: it gets as far as its own
        // refusal (this runner has no such project), with a job directory
        // made and removed on the way.
        runner.pending.remove(&1);
        runner.on_work(handed_out(98, "trust")).unwrap();
        let requests = seen.lock().unwrap().clone();
        assert_eq!(requests.len(), 2, "{requests:?}");
        assert!(requests[1].1.contains("unknown_project"), "{requests:?}");
    }

    #[test]
    fn a_result_waiting_behind_one_that_cannot_be_sent_is_journaled_at_once() {
        // From the closing review. The first result cannot be sent, so the
        // second is not reached; a restart must still find it.
        let (runner, _seen, _dir) = runner_and_double("claimed");
        let mut cfg = RunnerConfig::clone(&runner.cfg);
        cfg.daemon = "http://127.0.0.1:1".into();
        let mut runner = Runner::new(cfg).unwrap();
        let state_dir = runner.cfg.state_dir.clone();
        runner
            .report_recipe("rotate-logs", 1, "recipe_failed", None, None)
            .unwrap_err();
        runner.report("web", 2, "trusted", None, false).unwrap_err();
        runner
            .report_recipe("rotate-logs", 3, "recipe_failed", None, None)
            .unwrap_err();
        for (paths, id, result) in [
            (
                ProjectPaths::for_recipe_job(&state_dir, "rotate-logs", 1).unwrap(),
                1,
                "recipe_failed",
            ),
            (ProjectPaths::new(&state_dir, "web").unwrap(), 2, "trusted"),
            (
                ProjectPaths::for_recipe_job(&state_dir, "rotate-logs", 3).unwrap(),
                3,
                "recipe_failed",
            ),
        ] {
            match Journal::new(&paths).unfinished().unwrap() {
                Some(Unfinished::Reporting {
                    job, result: kept, ..
                }) => assert_eq!((job, kept.as_str()), (id, result)),
                other => panic!("job {id}: {other:?}"),
            }
        }
    }

    #[test]
    fn jobs_the_daemon_reports_claimed_are_failed_without_a_worker_however_many() {
        // Review finding S-F3. Sixteen submitted recipe jobs, and a daemon
        // that says every one of them is claimed. The claim's answer, and
        // the approval in it, never reached this runner, so nothing can
        // run: each is reported failed from the polling thread. Before the
        // fix each got a worker thread, sixteen at once against a limit of
        // four, several of them for one recipe that is not `parallel`.
        let (mut runner, seen, _dir) = runner_and_double("claimed");
        let state_dir = runner.cfg.state_dir.clone();
        for id in 1..=MAX_PENDING as u64 {
            let record = nonce_record(&state_dir, "rotate-logs", id).unwrap();
            record.submit(id, &format!("{id:064}")).unwrap();
            runner.pending.insert(id, waiting(id, true));
        }
        runner.check_pending(None).unwrap();
        assert_eq!(runner.running.len(), 0, "no worker was started");
        assert!(runner.pending.is_empty());
        let requests = seen.lock().unwrap().clone();
        let finishes: Vec<serde_json::Value> = requests
            .iter()
            .filter(|(path, _)| path == "/api/runner/finish")
            .map(|(_, body)| serde_json::from_str(body).unwrap())
            .collect();
        assert_eq!(finishes.len(), MAX_PENDING, "{requests:?}");
        for finish in &finishes {
            assert_eq!(finish["result"], "recipe_failed", "{finish}");
            assert_eq!(
                finish["failure"]["category"], "approval_unverified",
                "{finish}"
            );
            assert!(finish.get("run").is_none(), "{finish}");
        }
        // Each job's record went with it, its nonce never spent.
        let recipe = ProjectPaths::for_recipe(&state_dir, "rotate-logs").unwrap();
        assert_eq!(recipe_job_ids(&recipe).unwrap().0, Vec::<u64>::new());
        // A trust in the same position is still carried out by `execute`,
        // as it always was: here it fails for want of the project.
        runner.pending.insert(40, waiting(40, false));
        runner.check_pending(None).unwrap();
        let requests = seen.lock().unwrap().clone();
        assert!(
            requests.last().unwrap().1.contains("apply_failed"),
            "{requests:?}"
        );
        assert_eq!(runner.running.len(), 0);
    }

    #[test]
    fn an_orphan_waiting_to_be_settled_that_is_planned_again_keeps_its_state() {
        // Review finding S-F2. Job 7 was first seen as an approval with no
        // plan behind it, its claim's answer was lost, and it waits on
        // `unsettled`. Then the daemon hands the same id out as new work
        // and the runner plans and submits it: its state directory now
        // holds the nonce its approval will need. Settling the old orphan
        // must not remove that directory. Before the fix `settle_orphans`
        // asked the daemon, was told `waiting`, and removed it.
        let (mut runner, seen, _dir) = runner_and_double("waiting");
        let state_dir = runner.cfg.state_dir.clone();
        runner.unsettled.push(("rotate-logs".to_string(), 7));
        let record = nonce_record(&state_dir, "rotate-logs", 7).unwrap();
        record.submit(7, &"7".repeat(64)).unwrap();
        runner.pending.insert(7, waiting(7, true));
        runner.settle_orphans().unwrap();
        assert!(runner.unsettled.is_empty(), "dropped from the list");
        assert!(seen.lock().unwrap().is_empty(), "and the daemon not asked");
        record.spend(7, &"7".repeat(64)).unwrap();
        assert!(runner.pending.contains_key(&7));

        // An orphan nothing has planned again is still settled: the daemon
        // is asked, and a job it says is neither claimed nor approved has
        // its state removed.
        runner.unsettled.push(("rotate-logs".to_string(), 9));
        let record = nonce_record(&state_dir, "rotate-logs", 9).unwrap();
        record.submit(9, &"9".repeat(64)).unwrap();
        runner.settle_orphans().unwrap();
        assert!(runner.unsettled.is_empty());
        assert!(
            seen.lock()
                .unwrap()
                .iter()
                .any(|(path, _)| path == "/api/job/9")
        );
        assert!(
            record.spend(9, &"9".repeat(64)).is_err(),
            "its state is gone"
        );
    }

    #[test]
    fn an_orphan_is_dropped_only_when_settled_or_taken_over_by_its_own_job() {
        // Recheck finding N3. The first fix for S-F2 took an id off the
        // list as soon as it was handed out as new work, by id alone. If
        // the id came back as another kind, or under another name, or the
        // planning came to nothing, the orphan's own claimed entry was then
        // settled by nobody until a restart. An orphan now stays on the
        // list until it is settled, or until the job in `pending` is the
        // same recipe's and so has taken over its record.
        let (mut runner, seen, _dir) = runner_and_double("waiting");
        let state_dir = runner.cfg.state_dir.clone();
        let orphan = |id: u64| {
            let paths = ProjectPaths::for_recipe_job(&state_dir, "rotate-logs", id).unwrap();
            Journal::new(&paths).claim(id, "recipe").unwrap();
            paths
        };
        let asked = |seen: &Seen, id: u64| {
            seen.lock()
                .unwrap()
                .iter()
                .any(|(path, _)| *path == format!("/api/job/{id}"))
        };
        let listed =
            |runner: &Runner, id: u64| runner.unsettled.contains(&("rotate-logs".to_string(), id));

        // The same id handed out again as a trust, and submitted.
        let as_trust = orphan(20);
        runner.unsettled.push(("rotate-logs".to_string(), 20));
        runner.pending.insert(20, waiting(20, false));
        runner.settle_orphans().unwrap();
        assert!(
            listed(&runner, 20),
            "kept: the trust is not this recipe's job"
        );
        assert!(
            !asked(&seen, 20),
            "and nothing asked while the trust is ours"
        );
        assert!(as_trust.journal_json().exists(), "its record untouched");
        // The same id under another recipe's name.
        let other_name = orphan(21);
        runner.unsettled.push(("rotate-logs".to_string(), 21));
        runner
            .pending
            .insert(21, waiting_as(21, true, "another-recipe"));
        runner.settle_orphans().unwrap();
        assert!(listed(&runner, 21), "kept: another recipe's job");
        assert!(other_name.journal_json().exists());
        // The same id handed out as new work whose planning comes to
        // nothing (refused here: this runner has no such recipe).
        let unplanned = orphan(22);
        runner.unsettled.push(("rotate-logs".to_string(), 22));
        runner.on_work(handed_out(22, "recipe")).unwrap();
        assert!(
            listed(&runner, 22),
            "kept: being handed out settles nothing"
        );
        assert!(unplanned.journal_json().exists());
        assert!(!runner.pending.contains_key(&22));

        // Once those jobs are out of the way, each orphan is settled: the
        // daemon is asked, says the job is neither claimed nor approved,
        // and the orphan's entry is closed with its directory.
        runner.pending.clear();
        runner.settle_orphans().unwrap();
        assert!(runner.unsettled.is_empty());
        for (id, paths) in [(20, &as_trust), (21, &other_name), (22, &unplanned)] {
            assert!(asked(&seen, id), "{id}");
            assert!(!paths.dir().exists(), "{id}: closed");
        }
    }

    #[test]
    fn a_stop_warns_of_open_records_and_of_records_it_could_not_read() {
        let found = |open, unchecked| OpenRecipeJobs { open, unchecked };
        assert_eq!(open_records_warning(found(0, false)), None);
        let some = open_records_warning(found(2, false)).unwrap();
        assert!(
            some.starts_with("shoephone-runner: WARNING: 2 recipe job record(s) are still open")
        );
        // Unreadable is never silence, even with nothing found open.
        for open in [0, 3] {
            let unread = open_records_warning(found(open, true)).unwrap();
            assert!(
                unread.starts_with("shoephone-runner: WARNING: "),
                "{unread}"
            );
            assert!(unread.contains("could not be checked"), "{unread}");
            assert!(unread.contains(&format!("({open} found open")), "{unread}");
        }
    }

    #[test]
    fn only_a_directory_with_a_journal_and_nothing_else_is_taken_for_an_orphans() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        assert!(!holds_only_a_journal(&d.join("missing")));
        assert!(!holds_only_a_journal(d), "empty: no journal");
        fs::write(d.join("journal.json"), b"{}").unwrap();
        assert!(holds_only_a_journal(d));
        fs::write(d.join("journal.json.tmp"), b"").unwrap();
        assert!(
            holds_only_a_journal(d),
            "a write's leftover is the journal's"
        );
        // Anything a project ever had beside its journal.
        for more in [
            "applied.json",
            "trusted.json",
            "install.json",
            "trusted.prev.json",
            "notes.txt",
        ] {
            fs::write(d.join(more), b"x").unwrap();
            assert!(!holds_only_a_journal(d), "{more}");
            fs::remove_file(d.join(more)).unwrap();
        }
        for more in [
            "trusted",
            "trusted.prev",
            "trusted.next",
            "plans",
            "incoming",
        ] {
            fs::create_dir(d.join(more)).unwrap();
            assert!(!holds_only_a_journal(d), "{more}/");
            fs::remove_dir(d.join(more)).unwrap();
        }
        assert!(holds_only_a_journal(d));
    }

    /// A first trust that was never claimed leaves a nonce record beside the
    /// journal, and nothing was ever trusted or applied there.
    #[test]
    fn a_nonce_record_beside_a_journal_is_still_an_orphans_directory() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        fs::write(d.join("journal.json"), b"{}").unwrap();
        fs::write(d.join("nonce.json"), b"{}").unwrap();
        fs::write(d.join("nonce.json.tmp"), b"").unwrap();
        assert!(holds_only_a_journal(d));
        fs::write(d.join("used-plans.json"), b"[]").unwrap();
        assert!(!holds_only_a_journal(d), "something was applied");
        fs::remove_file(d.join("used-plans.json")).unwrap();
        fs::remove_file(d.join("journal.json")).unwrap();
        assert!(!holds_only_a_journal(d), "no journal");
    }

    #[test]
    fn under_joins_relative_components() {
        assert_eq!(
            under(Path::new("/s"), "infra/web"),
            PathBuf::from("/s/infra/web")
        );
        assert_eq!(under(Path::new("/s"), "./x"), PathBuf::from("/s/x"));
    }

    #[test]
    fn read_nofollow_refuses_a_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        fs::write(&target, b"secret").unwrap();
        let link = dir.path().join("review.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(read_nofollow(&link, 1024).is_err());
        assert_eq!(read_nofollow(&target, 1024).unwrap(), b"secret");
        assert!(read_nofollow(&target, 3).is_err(), "over the limit");
    }

    fn daemon(http: u16, code: &str) -> Error {
        Error::Daemon {
            http,
            reply: crate::api::ErrorReply {
                code: code.into(),
                error: String::new(),
                until: None,
                now: None,
            },
        }
    }

    #[test]
    fn only_client_errors_are_permanent() {
        assert!(is_permanent(&daemon(409, "busy")));
        assert!(is_permanent(&daemon(401, "wrong_runner")));
        assert!(
            !is_permanent(&daemon(401, "stale_signature")),
            "re-signed on retry"
        );
        assert!(!is_permanent(&daemon(500, "x")));
        assert!(!is_permanent(&Error::Unreachable("down".into())));
        let moved = Error::Redirected {
            http: 302,
            to: None,
        };
        assert!(!is_permanent(&moved), "a result is kept, not dropped");
    }

    #[test]
    fn install_undo_restores_the_previous_trust() {
        let dir = tempfile::tempdir().unwrap();
        let paths = ProjectPaths::new(dir.path(), "web").unwrap();
        fs::create_dir_all(prev_dir(&paths)).unwrap();
        fs::write(prev_dir(&paths).join("old.tf"), b"old").unwrap();
        fs::write(prev_json(&paths), b"{\"old\":1}").unwrap();
        fs::create_dir_all(paths.trusted_dir()).unwrap();
        fs::write(paths.trusted_dir().join("new.tf"), b"new").unwrap();
        fs::write(paths.trusted_json(), b"{\"new\":1}").unwrap();
        save_json(&marker_path(&paths), &InstallMarker { had_old: true }).unwrap();
        install_undo(&paths);
        assert!(paths.trusted_dir().join("old.tf").exists());
        assert!(!paths.trusted_dir().join("new.tf").exists());
        assert_eq!(fs::read(paths.trusted_json()).unwrap(), b"{\"old\":1}");
        assert!(!marker_path(&paths).exists());
        assert!(!prev_dir(&paths).exists());

        // A first trust undone leaves nothing trusted.
        save_json(&marker_path(&paths), &InstallMarker { had_old: false }).unwrap();
        install_undo(&paths);
        assert!(!paths.trusted_dir().exists());
        assert!(!paths.trusted_json().exists());
    }

    /// A project with a live trust: `trusted/old.tf` and `trusted.json`.
    fn live_trust() -> (tempfile::TempDir, ProjectPaths) {
        let dir = tempfile::tempdir().unwrap();
        let paths = ProjectPaths::new(dir.path(), "web").unwrap();
        fs::create_dir_all(paths.trusted_dir()).unwrap();
        fs::write(paths.trusted_dir().join("old.tf"), b"old").unwrap();
        fs::write(paths.trusted_json(), b"{\"old\":1}").unwrap();
        (dir, paths)
    }

    fn assert_original(paths: &ProjectPaths) {
        assert_eq!(
            fs::read(paths.trusted_dir().join("old.tf")).unwrap(),
            b"old"
        );
        assert_eq!(fs::read(paths.trusted_json()).unwrap(), b"{\"old\":1}");
    }

    #[test]
    fn undo_before_any_rename_keeps_the_original_trust() {
        let (_dir, paths) = live_trust();
        save_json(&marker_path(&paths), &InstallMarker { had_old: true }).unwrap();
        assert!(install_undo(&paths));
        assert_original(&paths);
        assert!(!marker_path(&paths).exists());
    }

    #[test]
    fn undo_after_a_failed_first_rename_keeps_the_original_trust() {
        let (_dir, paths) = live_trust();
        // The new tree was copied, the marker written, and renaming
        // trusted/ to trusted.prev/ failed.
        let next = paths.dir().join("trusted.next");
        fs::create_dir_all(&next).unwrap();
        fs::write(next.join("new.tf"), b"new").unwrap();
        save_json(&marker_path(&paths), &InstallMarker { had_old: true }).unwrap();
        assert!(install_undo(&paths));
        assert_original(&paths);
        assert!(!next.exists(), "the partial next tree goes");
        assert!(!marker_path(&paths).exists());
    }

    #[test]
    fn undo_after_a_failed_json_rename_restores_both() {
        let (_dir, paths) = live_trust();
        save_json(&marker_path(&paths), &InstallMarker { had_old: true }).unwrap();
        // trusted/ moved to trusted.prev/; moving trusted.json failed, so
        // it is still the original and trusted/ is absent.
        fs::rename(paths.trusted_dir(), prev_dir(&paths)).unwrap();
        assert!(install_undo(&paths));
        assert_original(&paths);
        assert!(!prev_dir(&paths).exists());
        assert!(!marker_path(&paths).exists());
    }

    #[test]
    fn a_failed_restore_keeps_the_marker_for_the_next_start() {
        let (_dir, paths) = live_trust();
        save_json(&marker_path(&paths), &InstallMarker { had_old: true }).unwrap();
        fs::rename(paths.trusted_dir(), prev_dir(&paths)).unwrap();
        // A read-only project directory makes the rename back fail.
        fs::set_permissions(paths.dir(), fs::Permissions::from_mode(0o500)).unwrap();
        let first = install_undo(&paths);
        fs::set_permissions(paths.dir(), fs::Permissions::from_mode(0o700)).unwrap();
        if unsafe { libc::geteuid() } == 0 {
            return; // root ignores the mode; nothing to observe
        }
        assert!(!first);
        assert!(marker_path(&paths).exists(), "kept for the next start");
        assert!(prev_dir(&paths).exists(), "the previous trust is not lost");
        assert!(install_undo(&paths), "the retry succeeds");
        assert_original(&paths);
    }

    #[test]
    fn a_failed_json_restore_keeps_the_previous_record() {
        let (_dir, paths) = live_trust();
        // trusted/ is back, but moving trusted.prev.json back failed.
        fs::rename(paths.trusted_json(), prev_json(&paths)).unwrap();
        remove_leftovers(&paths);
        assert_eq!(
            fs::read(prev_json(&paths)).unwrap(),
            b"{\"old\":1}",
            "the only copy of the record is kept for the next start"
        );
        recover_unmarked(&paths);
        assert_original(&paths);
        assert!(!prev_json(&paths).exists());
    }

    #[test]
    fn an_unmarked_prev_with_no_trusted_tree_is_restored() {
        let (_dir, paths) = live_trust();
        fs::rename(paths.trusted_dir(), prev_dir(&paths)).unwrap();
        fs::rename(paths.trusted_json(), prev_json(&paths)).unwrap();
        recover_unmarked(&paths);
        assert_original(&paths);
        assert!(!prev_dir(&paths).exists());

        // With trusted/ present, an unmarked prev is a leftover.
        fs::create_dir_all(prev_dir(&paths)).unwrap();
        recover_unmarked(&paths);
        assert!(!prev_dir(&paths).exists());
        assert_original(&paths);
    }
}
