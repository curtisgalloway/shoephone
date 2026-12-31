// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The life of a Terraform job: a runner plans it, the approver signs the
//! plan's scope, and the runner claims the approval once and acts on it.
//!
//! This is the sibling of [`crate::grant`] and has the same shape: a pure
//! state machine with no I/O, no clock of its own (every method takes the
//! time it should act as of) and no randomness except through [`Entropy`].
//! A job shares the approver's one slot, rate cap and cooldown with SSH
//! grants through [`Gate`], so the approver is never asked two questions at
//! once.
//!
//! A job holds the gate's slot from [`Jobs::request`] through `Queued`,
//! `Working` and `Waiting`, and releases it on every way out of those
//! states. `Approved` and `Claimed` jobs do not hold it, so an SSH request
//! can be filed while an apply runs.
//!
//! Admission has three rules, all in [`Jobs::request`]. Any request is
//! refused `Busy` while a job is `Queued`, `Working` or `Waiting`, so only
//! one job ever awaits a verdict. A `trust` or `apply` is also refused
//! while another `trust` or `apply` is `Approved` or `Claimed`. A recipe is
//! also refused while [`Policy::max_running_recipes`] recipes are `Approved`
//! or `Claimed`, or while one of the same name is, unless that recipe is
//! parallel. A running recipe does not block a `trust` or `apply`, and the
//! reverse.

use crate::host::{Duration, SystemTime, UNIX_EPOCH};
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::gate::{Gate, Occupant};
use crate::grant::{
    Entropy, LedgerFacts, Policy, Refusal, constant_time_eq, hex_nonce, match_code, printable,
};
use crate::scope::{ApplyScope, RecipeScope, TrustScope};

/// What a job asks for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum JobKind {
    /// Trust a code change, identified by the digest of its archive.
    Trust { archive_sha256: String },
    /// Apply a plan. `manifest` is the agent's raw JSON text, kept as the
    /// bytes it sent.
    Apply {
        manifest: String,
        allow_destroy: bool,
    },
    /// Run a named recipe. The job's `project` field holds the recipe name.
    /// `params` is the agent's opaque parameters text, kept like an apply's
    /// manifest and dropped when the job is done.
    Recipe { params: String },
}

impl JobKind {
    fn name(&self) -> &'static str {
        match self {
            JobKind::Trust { .. } => "trust",
            JobKind::Apply { .. } => "apply",
            JobKind::Recipe { .. } => "recipe",
        }
    }

    fn is_recipe(&self) -> bool {
        matches!(self, JobKind::Recipe { .. })
    }
}

/// The scope the approver signs, as the daemon enforces it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum JobScope {
    Trust(TrustScope),
    Apply(ApplyScope),
    Recipe(RecipeScope),
}

impl JobScope {
    /// The project, or for a recipe the recipe name.
    fn project(&self) -> &str {
        match self {
            JobScope::Trust(s) => &s.project,
            JobScope::Apply(s) => &s.project,
            JobScope::Recipe(s) => &s.recipe,
        }
    }

    /// The bytes the approver's device signs for this scope, or `None` when
    /// the scope is malformed. See [`TrustScope::bytes_to_sign`].
    pub fn bytes_to_sign(&self, nonce: &str) -> Option<Vec<u8>> {
        match self {
            JobScope::Trust(s) => s.bytes_to_sign(nonce),
            JobScope::Apply(s) => s.bytes_to_sign(nonce),
            JobScope::Recipe(s) => s.bytes_to_sign(nonce),
        }
    }

    fn is_well_formed(&self) -> bool {
        match self {
            JobScope::Trust(s) => s.is_well_formed(),
            JobScope::Apply(s) => s.is_well_formed(),
            JobScope::Recipe(s) => s.is_well_formed(),
        }
    }

    fn matches(&self, kind: &JobKind) -> bool {
        matches!(
            (self, kind),
            (JobScope::Trust(_), JobKind::Trust { .. })
                | (JobScope::Apply(_), JobKind::Apply { .. })
                | (JobScope::Recipe(_), JobKind::Recipe { .. })
        )
    }
}

/// Why a job did not complete, as the runner reports it. `detail` is
/// runner-authored text only; the daemon never puts agent prose in it.
/// `errors` is Terraform's own error text, cleaned and bounded by the
/// runner, and only ever set on a failed plan of a Terraform job (see
/// [`crate::text::MAX_FAILURE_ERRORS`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Failure {
    pub category: String,
    pub addresses: Vec<String>,
    pub detail: Option<String>,
    pub errors: Vec<String>,
}

/// How a job ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum JobResult {
    Trusted,
    Applied,
    /// The runner declined to plan (policy, bad input).
    Refused(Failure),
    /// Planning failed, or ran out of time.
    PlanFailed(Failure),
    ApplyFailed(Failure),
    /// A recipe ran to a successful end.
    Ran,
    /// A recipe ran and failed, or ran out of time.
    RecipeFailed(Failure),
    /// The runner lost track of whether the apply finished.
    OutcomeUnknown,
    Declined,
    TimedOut,
    Killed,
}

/// Where a job is in its life.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum JobState {
    /// Filed, not yet picked up by the project's runner.
    Queued,
    /// The runner is planning.
    Working {
        runner: String,
    },
    /// The scope is submitted and frozen; the approver has not answered.
    Waiting {
        scope: JobScope,
        nonce: String,
        since: SystemTime,
    },
    /// The approver said yes; the runner has not claimed it yet.
    Approved {
        scope: JobScope,
    },
    /// The runner took the approval and is acting on it.
    Claimed,
    Done(JobResult),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Job {
    pub id: u64,
    pub project: String,
    pub kind: JobKind,
    pub state: JobState,
    pub reason: String,
    pub created: SystemTime,
    /// Shown on the phone and printed by the requester, so a person can see
    /// that the two are talking about the same request.
    pub match_code: String,
    /// The caller that signed the request, verified by the daemon; `None`
    /// when nothing signed it. Never part of a signed text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller: Option<String>,
}

/// One entry for the approver's ledger, drained with [`Jobs::take_events`].
/// `kind` is `"trust"`, `"apply"` or `"recipe"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobEvent {
    Requested {
        id: u64,
        project: String,
        kind: &'static str,
        reason: String,
        at: SystemTime,
    },
    Started {
        id: u64,
        project: String,
        kind: &'static str,
        at: SystemTime,
    },
    Waiting {
        id: u64,
        project: String,
        kind: &'static str,
        at: SystemTime,
    },
    Approved {
        id: u64,
        project: String,
        at: SystemTime,
    },
    /// Planning ended without a scope: the runner refused or failed, or
    /// planning timed out.
    Refused {
        id: u64,
        project: String,
        category: String,
        at: SystemTime,
    },
    Applied {
        id: u64,
        project: String,
        at: SystemTime,
    },
    Trusted {
        id: u64,
        project: String,
        at: SystemTime,
    },
    ApplyFailed {
        id: u64,
        project: String,
        at: SystemTime,
    },
    /// A recipe ran to a successful end. `project` is the recipe name.
    Ran {
        id: u64,
        project: String,
        at: SystemTime,
    },
    /// A recipe ran and failed. `project` is the recipe name.
    RecipeFailed {
        id: u64,
        project: String,
        at: SystemTime,
    },
    OutcomeUnknown {
        id: u64,
        project: String,
        at: SystemTime,
    },
    /// A runner reported `outcome_unknown` for an id this daemon never handed
    /// out. No id is kept: it could be one to come, or one the storage
    /// cannot hold.
    Unissued { project: String, at: SystemTime },
    Declined {
        id: u64,
        project: String,
        at: SystemTime,
    },
    TimedOut {
        id: u64,
        project: String,
        at: SystemTime,
    },
    Killed {
        id: u64,
        project: String,
        at: SystemTime,
    },
}

/// Whether `scope` is one that [`Jobs::submit`] would have taken for `job`.
fn scope_fits(scope: &JobScope, job: &Job) -> bool {
    scope.is_well_formed() && scope.matches(&job.kind) && scope.project() == job.project
}

fn is_hex(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A job plus what the policy said when it was filed. `approve` takes no
/// policy, so the two limits it enforces travel with the job.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry {
    job: Job,
    /// When the scope was submitted, i.e. how old the plan is.
    plan_at: Option<SystemTime>,
    plan_timeout: Duration,
    approval_ttl: Duration,
    max_plan_age: Duration,
    claim_ttl: Duration,
    /// When the runner claimed it, for [`lapse_claimed`].
    claimed_at: Option<SystemTime>,
    /// When the job reached `Done`, for [`Jobs::prune`].
    done_at: Option<SystemTime>,
    /// The scope a claim by this instance took, for [`Jobs::unclaim`].
    #[serde(skip)]
    claimed_from: Option<JobScope>,
    /// For a trust with no baseline submitted over a project that already
    /// trusts something, the digest it is to replace (see
    /// [`Jobs::set_replaces`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    replaces: Option<String>,
}

impl Entry {
    /// End the job as of `at`. An apply job's manifest text and a recipe
    /// job's parameters text are dropped here: they can hold values nobody
    /// needs once the job is over.
    fn settle(&mut self, result: JobResult, at: SystemTime) {
        self.job.state = JobState::Done(result);
        self.done_at = Some(at);
        match &mut self.job.kind {
            JobKind::Apply { manifest, .. } => *manifest = String::new(),
            JobKind::Recipe { params } => *params = String::new(),
            JobKind::Trust { .. } => {}
        }
    }

    /// True while the job is `Approved` or `Claimed`: approved, off the
    /// gate's slot, and not yet over.
    fn running(&self) -> bool {
        matches!(
            self.job.state,
            JobState::Approved { .. } | JobState::Claimed
        )
    }

    /// True while the job is `Queued`, `Working` or `Waiting`, the states
    /// that hold the gate's slot.
    fn awaiting(&self) -> bool {
        matches!(
            self.job.state,
            JobState::Queued | JobState::Working { .. } | JobState::Waiting { .. }
        )
    }
}

/// How long a finished job stays visible to its requester.
const DONE_RETENTION: Duration = Duration::from_secs(60 * 60);

/// Fail a `Queued` or `Working` job that outlived `plan_timeout`, dated to
/// when it lapsed, with no strike. Returns whether it did.
fn lapse_planning(
    entry: &mut Entry,
    events: &mut Vec<JobEvent>,
    gate: &mut Gate,
    now: SystemTime,
) -> bool {
    if !matches!(entry.job.state, JobState::Queued | JobState::Working { .. }) {
        return false;
    }
    let lapsed = entry.job.created + entry.plan_timeout;
    if lapsed > now {
        return false;
    }
    entry.settle(
        JobResult::PlanFailed(Failure {
            category: "plan_timeout".into(),
            addresses: Vec::new(),
            detail: None,
            errors: Vec::new(),
        }),
        now,
    );
    events.push(JobEvent::Refused {
        id: entry.job.id,
        project: entry.job.project.clone(),
        category: "plan_timeout".into(),
        at: lapsed,
    });
    gate.release(Occupant::Job(entry.job.id));
    true
}

/// Time out an `Approved` job nobody claimed within `max_plan_age` of its
/// plan, dated to when it lapsed, with no strike. Returns whether it did.
fn lapse_approved(entry: &mut Entry, events: &mut Vec<JobEvent>, now: SystemTime) -> bool {
    if !matches!(entry.job.state, JobState::Approved { .. }) {
        return false;
    }
    let lapsed = entry.plan_at.unwrap_or(entry.job.created) + entry.max_plan_age;
    if lapsed > now {
        return false;
    }
    entry.settle(JobResult::TimedOut, now);
    events.push(JobEvent::TimedOut {
        id: entry.job.id,
        project: entry.job.project.clone(),
        at: lapsed,
    });
    true
}

/// Record a `Claimed` job whose runner has not reported within `claim_ttl`
/// as `OutcomeUnknown`, dated to when it lapsed. Nobody knows whether the
/// apply ran, and a runner that lost its result must not block every later
/// job. Returns whether it did.
fn lapse_claimed(entry: &mut Entry, events: &mut Vec<JobEvent>, now: SystemTime) -> bool {
    if entry.job.state != JobState::Claimed {
        return false;
    }
    let lapsed = entry.claimed_at.unwrap_or(entry.job.created) + entry.claim_ttl;
    if lapsed > now {
        return false;
    }
    entry.settle(JobResult::OutcomeUnknown, now);
    events.push(JobEvent::OutcomeUnknown {
        id: entry.job.id,
        project: entry.job.project.clone(),
        at: lapsed,
    });
    true
}

/// Time out a `Waiting` job whose approval window has closed, dated to when
/// it lapsed, with a strike as of that moment. Returns whether it did.
fn lapse_waiting(
    entry: &mut Entry,
    events: &mut Vec<JobEvent>,
    gate: &mut Gate,
    policy: &Policy,
    now: SystemTime,
) -> bool {
    let JobState::Waiting { since, .. } = &entry.job.state else {
        return false;
    };
    let lapsed = *since + entry.approval_ttl;
    if lapsed > now {
        return false;
    }
    entry.settle(JobResult::TimedOut, now);
    events.push(JobEvent::TimedOut {
        id: entry.job.id,
        project: entry.job.project.clone(),
        at: lapsed,
    });
    gate.release(Occupant::Job(entry.job.id));
    gate.strike_at(lapsed, policy);
    true
}

/// End a job as `Refused` without striking: the agent did not cause it.
fn refuse_unstruck(entry: &mut Entry, events: &mut Vec<JobEvent>, now: SystemTime, category: &str) {
    entry.settle(
        JobResult::Refused(Failure {
            category: category.into(),
            addresses: Vec::new(),
            detail: None,
            errors: Vec::new(),
        }),
        now,
    );
    events.push(JobEvent::Refused {
        id: entry.job.id,
        project: entry.job.project.clone(),
        category: category.into(),
        at: now,
    });
}

/// [`refuse_unstruck`] for a job that still holds the slot.
fn refuse_waiting(
    entry: &mut Entry,
    events: &mut Vec<JobEvent>,
    gate: &mut Gate,
    now: SystemTime,
    category: &str,
) {
    refuse_unstruck(entry, events, now, category);
    gate.release(Occupant::Job(entry.job.id));
}

/// What a project is trusted at: the candidate digest, and the schema
/// digest it was trusted under. An apply must name both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedRevision {
    pub digest: String,
    pub schema: String,
}

/// Whether `scope` names what `project` is trusted at now.
fn apply_trusted(trusted: &BTreeMap<String, Option<TrustedRevision>>, scope: &ApplyScope) -> bool {
    matches!(
        trusted.get(&scope.project),
        Some(Some(t)) if t.digest == scope.revision && t.schema == scope.schema
    )
}

/// The digest `project` is trusted at now, if any.
fn trusted_digest(
    trusted: &BTreeMap<String, Option<TrustedRevision>>,
    project: &str,
) -> Option<String> {
    trusted.get(project).cloned().flatten().map(|t| t.digest)
}

/// What the project must be trusted at for trust `t` to stand: its baseline,
/// or, for one that names none, what it replaces.
fn expected_trust<'a>(t: &'a TrustScope, replaces: &'a Option<String>) -> &'a Option<String> {
    if replaces.is_some() {
        replaces
    } else {
        &t.baseline
    }
}

/// Who serves a recipe, and whether runs of it may overlap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipeInfo {
    /// The name of the runner that serves the recipe.
    pub runner: String,
    /// Whether a second run may start while one is `Approved` or `Claimed`.
    pub parallel: bool,
}

/// Which family of admission rules a request falls under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    /// `trust` and `apply`, which exclude each other while running.
    Terraform,
    Recipe,
}

impl Class {
    fn of(kind: &JobKind) -> Class {
        if kind.is_recipe() {
            Class::Recipe
        } else {
            Class::Terraform
        }
    }
}

/// Every job, in the form that outlives the process: what [`Jobs::snapshot`]
/// gives and [`Jobs::restore`] takes. Each job is kept as a value of its own,
/// so that one that cannot be read is dropped without the others.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JobsSnapshot {
    #[serde(default)]
    pub jobs: Vec<Value>,
    /// The latest time the instance had seen.
    #[serde(default = "epoch")]
    pub high_water: SystemTime,
}

fn epoch() -> SystemTime {
    UNIX_EPOCH
}

impl Default for JobsSnapshot {
    fn default() -> Self {
        JobsSnapshot {
            jobs: Vec::new(),
            high_water: UNIX_EPOCH,
        }
    }
}

/// One job as saved: the job, its limits, and the runner that served it then.
#[derive(Serialize, Deserialize)]
struct SavedJob {
    runner: String,
    entry: Entry,
}

/// The id in a saved job, read without reading the rest of it.
fn saved_id(job: &Value) -> Option<u64> {
    job.pointer("/entry/job/id")?.as_u64()
}

impl JobsSnapshot {
    /// The ids [`Jobs::restore`] asks the ledger about.
    pub fn ids(&self) -> impl Iterator<Item = u64> + '_ {
        self.jobs.iter().filter_map(saved_id)
    }

    /// Whether `other` holds the same jobs. The high-water mark is left out,
    /// as in [`crate::grant::Snapshot::same_state`].
    pub fn same_state(&self, other: &JobsSnapshot) -> bool {
        self.jobs == other.jobs
    }
}

/// A saved job or attest request that was not brought back, for the daemon to
/// log. It names the id and the reason and nothing the job held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dropped {
    /// `job` or `attest request`.
    pub what: &'static str,
    /// `None` when the saved text does not give one.
    pub id: Option<u64>,
    pub why: &'static str,
}

impl std::fmt::Display for Dropped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.id {
            Some(id) => write!(f, "{} {id}: {}", self.what, self.why),
            None => write!(f, "a saved {}: {}", self.what, self.why),
        }
    }
}

/// Every job this instance has seen, and the rules for moving them along.
#[derive(Debug)]
pub struct Jobs {
    /// Project to the name of the runner that serves it.
    projects: BTreeMap<String, String>,
    /// Recipe name to its runner and whether it is parallel.
    recipes: BTreeMap<String, RecipeInfo>,
    /// The currently trusted revision, per project.
    trusted: BTreeMap<String, Option<TrustedRevision>>,
    entries: Vec<Entry>,
    events: Vec<JobEvent>,
    /// The latest `now` any method has seen; every method clamps up to it,
    /// as [`crate::grant::Grants`] does, so a clock that steps backward
    /// cannot resurrect an expired job.
    high_water: SystemTime,
}

impl Jobs {
    pub fn new(projects: BTreeMap<String, String>) -> Jobs {
        Jobs {
            projects,
            recipes: BTreeMap::new(),
            trusted: BTreeMap::new(),
            entries: Vec::new(),
            events: Vec::new(),
            high_water: UNIX_EPOCH,
        }
    }

    /// Note the verified caller of job `id`.
    pub fn set_caller(&mut self, id: u64, caller: &str) {
        if let Some(e) = self.entries.iter_mut().find(|e| e.job.id == id) {
            e.job.caller = Some(caller.to_owned());
        }
    }

    /// What [`Jobs::restore`] needs to bring the jobs back.
    pub fn snapshot(&self) -> JobsSnapshot {
        let saved = |entry: &Entry| {
            let runner = self.runner_for(&entry.job).unwrap_or_default().to_owned();
            serde_json::to_value(SavedJob {
                runner,
                entry: entry.clone(),
            })
            // Nothing in a job fails to serialize; a null is dropped at
            // the next start.
            .unwrap_or_default()
        };
        JobsSnapshot {
            jobs: self.entries.iter().map(saved).collect(),
            high_water: self.high_water,
        }
    }

    /// Take up where a snapshot left off, keeping only what the audit ledger
    /// and the configuration both stand behind. Call it once, on a fresh
    /// instance that already has its projects and recipes. It returns what
    /// it left out.
    ///
    /// A job comes back only if the ledger shows, for its id, what its state
    /// claims: a job not yet over was filed (with this kind, for this
    /// project or recipe) and has not ended (a line that ends it counts only
    /// when it names the same one), one still to be decided has no
    /// approval, and an approved or claimed one has. A finished job can
    /// grant nothing and needs no line. A job whose project or recipe now
    /// has another runner, or none, is dropped whatever its state.
    ///
    /// The ledger proves that a job was filed and approved, not what was
    /// approved: no line carries a digest of the scope. That is accepted:
    /// someone who can write `state.json` can normally write the ledger
    /// too, and the runner checks the approver's signature over the scope
    /// itself: always for a recipe, and for a trust or an apply only with
    /// its `[approval] terraform = "required"`.
    pub fn restore(&mut self, snapshot: JobsSnapshot, ledger: &LedgerFacts) -> Vec<Dropped> {
        let mut dropped = Vec::new();
        for value in snapshot.jobs {
            let id = saved_id(&value);
            // The parse error could quote what the job holds, so it goes no
            // further than this.
            let why = match serde_json::from_value::<SavedJob>(value) {
                Err(_) => "it cannot be read",
                Ok(saved) => match self.refusal(&saved, ledger) {
                    Some(why) => why,
                    None => {
                        self.entries.push(saved.entry);
                        continue;
                    }
                },
            };
            dropped.push(Dropped {
                what: "job",
                id,
                why,
            });
        }
        self.high_water = self.high_water.max(snapshot.high_water);
        dropped
    }

    /// Why a saved job may not come back, if it may not.
    fn refusal(&self, saved: &SavedJob, ledger: &LedgerFacts) -> Option<&'static str> {
        let job = &saved.entry.job;
        if self.index(job.id).is_some() {
            return Some("its id is saved twice");
        }
        if self.runner_for(job) != Some(saved.runner.as_str()) {
            return Some("its project or recipe has another runner now, or none");
        }
        let fits = match &job.state {
            JobState::Working { runner } => *runner == saved.runner,
            JobState::Waiting { scope, nonce, .. } => {
                scope_fits(scope, job) && nonce.len() == 64 && is_hex(nonce)
            }
            JobState::Approved { scope } => scope_fits(scope, job),
            JobState::Queued | JobState::Claimed | JobState::Done(_) => true,
        };
        if !fits {
            return Some("its saved state does not fit it");
        }
        let approved = match job.state {
            JobState::Done(_) => return None,
            JobState::Queued | JobState::Working { .. } | JobState::Waiting { .. } => false,
            JobState::Approved { .. } | JobState::Claimed => true,
        };
        let filed = ledger
            .job_requested
            .get(&job.id)
            .is_some_and(|(kind, name)| kind == job.kind.name() && *name == job.project);
        if !filed {
            Some("the ledger does not show it filed")
        } else if ledger.job_ended.contains(&(job.id, job.project.clone())) {
            Some("the ledger shows it over")
        } else if ledger.job_approved.contains(&job.id) != approved {
            Some("the ledger does not agree about its approval")
        } else {
            None
        }
    }

    /// Whether job `id` awaits a verdict, and so holds the gate's slot.
    pub fn waits_in_slot(&self, id: u64) -> bool {
        self.index(id).is_some_and(|i| self.entries[i].awaiting())
    }

    /// Every job this instance holds.
    pub fn all(&self) -> impl Iterator<Item = &Job> {
        self.entries.iter().map(|e| &e.job)
    }

    /// Drop the approved, unclaimed jobs that `stands` does not hold for. A
    /// claimed one is already with its runner and stays.
    pub fn drop_approvals(&mut self, stands: impl Fn(u64) -> bool) -> Vec<Dropped> {
        let mut dropped = Vec::new();
        self.entries.retain(|e| {
            let keep = !matches!(e.job.state, JobState::Approved { .. }) || stands(e.job.id);
            if !keep {
                dropped.push(Dropped {
                    what: "job",
                    id: Some(e.job.id),
                    why: "the device that approved it is not enrolled",
                });
            }
            keep
        });
        dropped
    }

    /// Forget a restored job that lacks something it needs to go on.
    pub fn discard(&mut self, id: u64) {
        self.entries.retain(|e| e.job.id != id);
    }

    /// Drop each job that awaits a verdict without holding the gate's slot,
    /// which would let a second request in beside it. The state is written
    /// whole, so this is a file that was edited or damaged.
    pub fn drop_unslotted(&mut self, holder: Option<Occupant>) -> Vec<Dropped> {
        let mut dropped = Vec::new();
        self.entries.retain(|e| {
            let keep = !e.awaiting() || holder == Some(Occupant::Job(e.job.id));
            if !keep {
                dropped.push(Dropped {
                    what: "job",
                    id: Some(e.job.id),
                    why: "it does not hold the slot it waits in",
                });
            }
            keep
        });
        dropped
    }

    /// Set the recipes this instance knows, replacing any set before. A
    /// recipe name is separate from a project name: the two never share a
    /// lookup.
    pub fn set_recipes(&mut self, recipes: BTreeMap<String, RecipeInfo>) {
        self.recipes = recipes;
    }

    /// Record what `project` is trusted at now. A trust scope whose
    /// baseline differs is refused as stale, and an apply scope whose
    /// revision or schema differs as untrusted.
    pub fn set_trusted(&mut self, project: &str, trusted: Option<TrustedRevision>) {
        self.trusted.insert(project.to_owned(), trusted);
    }

    /// Says that job `id`'s trust, which names no baseline, replaces
    /// `digest`: the project must still be trusted at it when the trust is
    /// approved, claimed and recorded. Call it only for the job whose scope
    /// was just submitted.
    pub fn set_replaces(&mut self, id: u64, digest: String) {
        if let Some(i) = self.index(id) {
            self.entries[i].replaces = Some(digest);
        }
    }

    /// What [`Jobs::set_replaces`] said of job `id`.
    pub fn replaces(&self, id: u64) -> Option<&str> {
        self.entries
            .iter()
            .find(|e| e.job.id == id)
            .and_then(|e| e.replaces.as_deref())
    }

    /// Drain the ledger entries recorded since the last call.
    pub fn take_events(&mut self) -> Vec<JobEvent> {
        std::mem::take(&mut self.events)
    }

    fn clamp(&mut self, now: SystemTime) -> SystemTime {
        let now = now.max(self.high_water);
        self.high_water = now;
        now
    }

    fn index(&self, id: u64) -> Option<usize> {
        self.entries.iter().position(|e| e.job.id == id)
    }

    /// The name of the runner that serves `project`, if the project is known.
    pub fn runner_of(&self, project: &str) -> Option<&str> {
        self.projects.get(project).map(String::as_str)
    }

    /// The name of the runner that serves the recipe `name`, if it is known.
    pub fn recipe_runner_of(&self, name: &str) -> Option<&str> {
        self.recipes.get(name).map(|r| r.runner.as_str())
    }

    /// The runner assigned to `job`: its recipe's for a recipe, its
    /// project's otherwise.
    fn runner_for(&self, job: &Job) -> Option<&str> {
        if job.kind.is_recipe() {
            self.recipe_runner_of(&job.project)
        } else {
            self.runner_of(&job.project)
        }
    }

    /// Whether `runner` serves `name` as a project or as a recipe. Only for a
    /// result about a job this instance does not know, where the name alone
    /// is all there is to go on.
    fn serves(&self, runner: &str, name: &str) -> bool {
        self.runner_of(name) == Some(runner) || self.recipe_runner_of(name) == Some(runner)
    }

    /// Refuse a project or recipe name this instance does not know.
    fn known(&self, class: Class, name: &str) -> Result<(), Refusal> {
        match class {
            Class::Terraform if !self.projects.contains_key(name) => Err(Refusal::UnknownProject),
            Class::Recipe if !self.recipes.contains_key(name) => Err(Refusal::UnknownRecipe),
            Class::Terraform | Class::Recipe => Ok(()),
        }
    }

    /// The refusals every admission shares, in order: a job awaits a
    /// verdict, then the class's own limits. Changes nothing.
    fn admission(&self, class: Class, policy: &Policy, name: &str) -> Result<(), Refusal> {
        if self.entries.iter().any(Entry::awaiting) {
            return Err(Refusal::Busy);
        }
        match class {
            Class::Terraform => {
                if self
                    .entries
                    .iter()
                    .any(|e| e.running() && !e.job.kind.is_recipe())
                {
                    return Err(Refusal::Busy);
                }
            }
            Class::Recipe => {
                // The limits hold for the life of the request: while this
                // one is queued, working or waiting, no other request is
                // admitted, so the running count can only fall before it is
                // approved.
                let running = self
                    .entries
                    .iter()
                    .filter(|e| e.running() && e.job.kind.is_recipe());
                if running.clone().count() >= policy.max_running_recipes {
                    return Err(Refusal::Busy);
                }
                let parallel = self.recipes.get(name).is_some_and(|r| r.parallel);
                if !parallel && running.into_iter().any(|e| e.job.project == name) {
                    return Err(Refusal::Busy);
                }
            }
        }
        Ok(())
    }

    /// Everything [`Jobs::request`] can refuse, in its order, changing
    /// nothing. Returns the reason as the job would keep it. A caller that
    /// writes something for the job asks this first.
    #[allow(clippy::too_many_arguments)]
    pub fn check_request(
        &self,
        now: SystemTime,
        gate: &Gate,
        policy: &Policy,
        project: &str,
        kind: &JobKind,
        reason: &str,
    ) -> Result<String, Refusal> {
        let now = now.max(self.high_water);
        let class = Class::of(kind);
        self.known(class, project)?;
        let reason = printable(reason.trim(), 200);
        if reason.is_empty() {
            return Err(Refusal::NoReason);
        }
        self.admission(class, policy, project)?;
        gate.check(now, policy)?;
        Ok(reason)
    }

    /// What [`Jobs::request`] would refuse for a `trust` or `apply` of
    /// `project` at `now`, in the same order, without changing anything. A
    /// cheap check to run before the agent's payload is decoded or hashed;
    /// `request` still decides.
    pub fn precheck(
        &self,
        now: SystemTime,
        gate: &Gate,
        policy: &Policy,
        project: &str,
    ) -> Result<(), Refusal> {
        let now = now.max(self.high_water);
        self.known(Class::Terraform, project)?;
        self.admission(Class::Terraform, policy, project)?;
        gate.check(now, policy)
    }

    /// [`Jobs::precheck`] for a recipe request.
    pub fn precheck_recipe(
        &self,
        now: SystemTime,
        gate: &Gate,
        policy: &Policy,
        recipe: &str,
    ) -> Result<(), Refusal> {
        let now = now.max(self.high_water);
        self.known(Class::Recipe, recipe)?;
        self.admission(Class::Recipe, policy, recipe)?;
        gate.check(now, policy)
    }

    /// Forget jobs that finished more than an hour before `now`.
    fn prune(&mut self, now: SystemTime) {
        self.entries
            .retain(|e| e.done_at.is_none_or(|at| at + DONE_RETENTION > now));
    }

    /// File a job. For a recipe, `project` is the recipe name. Refuses an
    /// unknown project or recipe, an empty reason, and, in this order, the
    /// admission rules in the module docs, then the gate's busy, cooldown
    /// and cap.
    #[allow(clippy::too_many_arguments)]
    pub fn request(
        &mut self,
        now: SystemTime,
        gate: &mut Gate,
        policy: &Policy,
        entropy: &mut dyn Entropy,
        id: u64,
        project: &str,
        kind: JobKind,
        reason: &str,
    ) -> Result<Job, Refusal> {
        let now = self.clamp(now);
        self.prune(now);
        let reason = self.check_request(now, gate, policy, project, &kind, reason)?;
        gate.tick(now, policy);
        gate.admit(now, policy, Occupant::Job(id))?;
        let job = Job {
            id,
            project: project.to_owned(),
            kind,
            state: JobState::Queued,
            reason,
            created: now,
            match_code: match_code(entropy),
            caller: None,
        };
        self.events.push(JobEvent::Requested {
            id,
            project: job.project.clone(),
            kind: job.kind.name(),
            reason: job.reason.clone(),
            at: now,
        });
        self.entries.push(Entry {
            job: job.clone(),
            plan_at: None,
            plan_timeout: policy.plan_timeout,
            approval_ttl: policy.approval_ttl,
            max_plan_age: policy.max_plan_age,
            claim_ttl: policy.claim_ttl,
            claimed_at: None,
            done_at: None,
            claimed_from: None,
            replaces: None,
        });
        Ok(job)
    }

    /// The runner asks for work, on any project or recipe it serves. An
    /// `Approved` job is returned as it is, until claimed, ahead of anything
    /// else; then a job this runner took and has not submitted; otherwise a
    /// `Queued` job moves to `Working`. A job past its limit is expired here
    /// instead of handed out.
    pub fn poll(&mut self, now: SystemTime, gate: &mut Gate, runner: &str) -> Option<Job> {
        let now = self.clamp(now);
        let mine: Vec<usize> = (0..self.entries.len())
            .filter(|&i| self.runner_for(&self.entries[i].job) == Some(runner))
            .collect();
        // Lapse every one of this runner's jobs before choosing, so an
        // expired approval is never handed out.
        for &i in &mine {
            let entry = &mut self.entries[i];
            if !lapse_planning(entry, &mut self.events, gate, now) {
                lapse_approved(entry, &mut self.events, now);
            }
        }
        // An approved job is handed out first, and again on every poll until
        // it is claimed. A runner that is waiting on an approval reads any
        // other answer as "that job is over" and discards its saved plan, so
        // a job queued behind an approval must not be shown ahead of it. The
        // queued job is not held up for long: the runner claims on its next
        // poll, and an approval nobody claims lapses.
        if let Some(approved) = mine
            .iter()
            .map(|&i| &self.entries[i])
            .find(|e| matches!(e.job.state, JobState::Approved { .. }))
        {
            return Some(approved.job.clone());
        }
        // A runner plans on the thread that polls, so it polls only when it is
        // planning nothing. A poll while its job is `Working` therefore means
        // that it does not have the job: the answer that handed it out was
        // lost, or the submit was, or the runner restarted. It is handed out
        // again rather than left to run into `plan_timeout`, which still
        // counts from when the job was filed.
        if let Some(lost) = mine
            .iter()
            .map(|&i| &self.entries[i])
            .find(|e| matches!(&e.job.state, JobState::Working { runner: r } if r == runner))
        {
            return Some(lost.job.clone());
        }
        for &i in &mine {
            let entry = &mut self.entries[i];
            if entry.job.state == JobState::Queued {
                entry.job.state = JobState::Working {
                    runner: runner.to_owned(),
                };
                self.events.push(JobEvent::Started {
                    id: entry.job.id,
                    project: entry.job.project.clone(),
                    kind: entry.job.kind.name(),
                    at: now,
                });
                return Some(entry.job.clone());
            }
        }
        None
    }

    /// The runner hands in the scope it planned. Accepted once, from
    /// `Working`, from the assigned runner; the scope is frozen from then on
    /// and the job waits on the approver under a fresh nonce. An apply
    /// planned from anything but the current trust ends `untrusted`.
    pub fn submit(
        &mut self,
        now: SystemTime,
        gate: &mut Gate,
        runner: &str,
        id: u64,
        scope: JobScope,
        entropy: &mut dyn Entropy,
    ) -> Result<(), Refusal> {
        let now = self.clamp(now);
        let i = self.index(id).ok_or(Refusal::NoSuchRequest)?;
        let entry = &mut self.entries[i];
        if lapse_planning(entry, &mut self.events, gate, now) {
            return Err(Refusal::NoSuchRequest);
        }
        match &entry.job.state {
            JobState::Working { runner: assigned } if assigned == runner => {}
            JobState::Working { .. } => return Err(Refusal::WrongRunner),
            JobState::Waiting { .. } | JobState::Approved { .. } | JobState::Claimed => {
                return Err(Refusal::ScopeFrozen);
            }
            JobState::Queued | JobState::Done(_) => return Err(Refusal::NoSuchRequest),
        }
        if !scope.is_well_formed() {
            return Err(Refusal::MalformedScope);
        }
        if !scope.matches(&entry.job.kind) || scope.project() != entry.job.project {
            return Err(Refusal::ScopeMismatch);
        }
        // A plan made from anything but the current trust is never shown.
        if let JobScope::Apply(a) = &scope
            && !apply_trusted(&self.trusted, a)
        {
            refuse_waiting(entry, &mut self.events, gate, now, "untrusted");
            return Err(Refusal::Untrusted);
        }
        entry.job.state = JobState::Waiting {
            scope,
            nonce: hex_nonce(entropy),
            since: now,
        };
        entry.plan_at = Some(now);
        self.events.push(JobEvent::Waiting {
            id,
            project: entry.job.project.clone(),
            kind: entry.job.kind.name(),
            at: now,
        });
        Ok(())
    }

    /// The runner ends planning without a scope: `Refused` or `PlanFailed`.
    /// No strike; the approver was never asked. Takes the gate because the
    /// job gives its slot back.
    pub fn refuse(
        &mut self,
        now: SystemTime,
        gate: &mut Gate,
        runner: &str,
        id: u64,
        result: JobResult,
    ) -> Result<(), Refusal> {
        let now = self.clamp(now);
        let category = match &result {
            JobResult::Refused(f) | JobResult::PlanFailed(f) => f.category.clone(),
            JobResult::Trusted
            | JobResult::Applied
            | JobResult::ApplyFailed(_)
            | JobResult::Ran
            | JobResult::RecipeFailed(_)
            | JobResult::OutcomeUnknown
            | JobResult::Declined
            | JobResult::TimedOut
            | JobResult::Killed => return Err(Refusal::ScopeMismatch),
        };
        let i = self.index(id).ok_or(Refusal::NoSuchRequest)?;
        let entry = &mut self.entries[i];
        if lapse_planning(entry, &mut self.events, gate, now) {
            return Err(Refusal::NoSuchRequest);
        }
        match &entry.job.state {
            JobState::Working { runner: assigned } if assigned == runner => {}
            JobState::Working { .. } => return Err(Refusal::WrongRunner),
            JobState::Queued
            | JobState::Waiting { .. }
            | JobState::Approved { .. }
            | JobState::Claimed
            | JobState::Done(_) => return Err(Refusal::NoSuchRequest),
        }
        entry.settle(result, now);
        self.events.push(JobEvent::Refused {
            id,
            project: entry.job.project.clone(),
            category,
            at: now,
        });
        gate.release(Occupant::Job(id));
        Ok(())
    }

    /// The approver signs. The nonce is compared in constant time and the
    /// scope by equality against the one frozen at submit. A trust scope
    /// must name the baseline currently trusted; an apply plan must be no
    /// older than the policy's `max_plan_age` and must name the revision and
    /// schema the project is trusted at now. On success the job is
    /// `Approved`, the strikes are forgotten and the slot is free.
    ///
    /// Any refusal leaves the job `Waiting`; it will time out by itself.
    pub fn approve(
        &mut self,
        now: SystemTime,
        gate: &mut Gate,
        policy: &Policy,
        id: u64,
        nonce: &str,
        scope: &JobScope,
    ) -> Result<(), Refusal> {
        let now = self.clamp(now);
        let i = self.index(id).ok_or(Refusal::NoSuchRequest)?;
        if lapse_waiting(&mut self.entries[i], &mut self.events, gate, policy, now) {
            return Err(Refusal::NoSuchRequest);
        }
        let entry = &self.entries[i];
        let JobState::Waiting {
            scope: frozen,
            nonce: expected,
            since,
        } = &entry.job.state
        else {
            return Err(Refusal::NoSuchRequest);
        };
        if !constant_time_eq(nonce.as_bytes(), expected.as_bytes()) {
            return Err(Refusal::NonceMismatch);
        }
        if !scope.matches(&entry.job.kind) || scope != frozen {
            return Err(Refusal::ScopeMismatch);
        }
        match scope {
            JobScope::Apply(a) => {
                if *since + entry.max_plan_age <= now {
                    let entry = &mut self.entries[i];
                    refuse_waiting(entry, &mut self.events, gate, now, "plan_too_old");
                    return Err(Refusal::PlanTooOld);
                }
                if !apply_trusted(&self.trusted, a) {
                    let entry = &mut self.entries[i];
                    refuse_waiting(entry, &mut self.events, gate, now, "untrusted");
                    return Err(Refusal::Untrusted);
                }
            }
            JobScope::Trust(t) => {
                let current = trusted_digest(&self.trusted, &t.project);
                if *expected_trust(t, &entry.replaces) != current {
                    let entry = &mut self.entries[i];
                    refuse_waiting(entry, &mut self.events, gate, now, "stale_baseline");
                    return Err(Refusal::StaleBaseline);
                }
            }
            // A recipe scope is checked by the runner against its own
            // definition when it claims; the daemon has nothing to compare.
            JobScope::Recipe(_) => {}
        }
        let frozen = frozen.clone();
        let entry = &mut self.entries[i];
        entry.job.state = JobState::Approved { scope: frozen };
        self.events.push(JobEvent::Approved {
            id,
            project: entry.job.project.clone(),
            at: now,
        });
        gate.approved();
        gate.release(Occupant::Job(id));
        Ok(())
    }

    /// The approver says no. Costs a cooldown.
    pub fn decline(
        &mut self,
        now: SystemTime,
        gate: &mut Gate,
        policy: &Policy,
        id: u64,
    ) -> Result<(), Refusal> {
        let now = self.clamp(now);
        let i = self.index(id).ok_or(Refusal::NoSuchRequest)?;
        let entry = &mut self.entries[i];
        if !matches!(entry.job.state, JobState::Waiting { .. }) {
            return Err(Refusal::NoSuchRequest);
        }
        entry.settle(JobResult::Declined, now);
        self.events.push(JobEvent::Declined {
            id,
            project: entry.job.project.clone(),
            at: now,
        });
        gate.release(Occupant::Job(id));
        gate.strike_at(now, policy);
        Ok(())
    }

    /// Take back the claim just made, which the daemon could not save: the
    /// job is `Approved` again, as it was before [`Jobs::claim`]. A claim
    /// writes no ledger line, so there is none to contradict this. Only for
    /// use under the lock the claim was made under, before anything has been
    /// handed out. `false` if `id` has no claim of this instance's to take
    /// back.
    pub fn unclaim(&mut self, id: u64) -> bool {
        let Some(i) = self.index(id) else {
            return false;
        };
        let entry = &mut self.entries[i];
        if entry.job.state != JobState::Claimed {
            return false;
        }
        let Some(scope) = entry.claimed_from.take() else {
            return false;
        };
        entry.job.state = JobState::Approved { scope };
        entry.claimed_at = None;
        true
    }

    /// The runner takes the approval, once, and gets the scope that was
    /// signed. A trust whose baseline moved, or an apply whose revision is no
    /// longer trusted (a live `untrust`), is refused instead, with no strike.
    pub fn claim(&mut self, now: SystemTime, runner: &str, id: u64) -> Result<JobScope, Refusal> {
        let now = self.clamp(now);
        let i = self.index(id).ok_or(Refusal::NoSuchRequest)?;
        let assigned = self.runner_for(&self.entries[i].job);
        if assigned != Some(runner) {
            return Err(Refusal::WrongRunner);
        }
        let entry = &mut self.entries[i];
        if lapse_approved(entry, &mut self.events, now) {
            return Err(Refusal::PlanTooOld);
        }
        match &entry.job.state {
            JobState::Approved { scope } => {
                let scope = scope.clone();
                match &scope {
                    JobScope::Trust(t) => {
                        let current = trusted_digest(&self.trusted, &t.project);
                        if *expected_trust(t, &entry.replaces) != current {
                            refuse_unstruck(entry, &mut self.events, now, "stale_baseline");
                            return Err(Refusal::StaleBaseline);
                        }
                    }
                    JobScope::Apply(a) => {
                        if !apply_trusted(&self.trusted, a) {
                            refuse_unstruck(entry, &mut self.events, now, "untrusted");
                            return Err(Refusal::Untrusted);
                        }
                    }
                    JobScope::Recipe(_) => {}
                }
                entry.job.state = JobState::Claimed;
                entry.claimed_at = Some(now);
                entry.claimed_from = Some(scope.clone());
                Ok(scope)
            }
            JobState::Claimed => Err(Refusal::AlreadyClaimed),
            JobState::Queued
            | JobState::Working { .. }
            | JobState::Waiting { .. }
            | JobState::Done(_) => Err(Refusal::NoSuchRequest),
        }
    }

    /// The runner reports how a claimed job ended. A result for an id this
    /// instance does not know (the daemon lost it mid-apply) is accepted
    /// only as `OutcomeUnknown`, and recorded as a bare event for `project`, which the runner
    /// must serve.
    pub fn finish(
        &mut self,
        now: SystemTime,
        runner: &str,
        project: &str,
        id: u64,
        result: JobResult,
    ) -> Result<(), Refusal> {
        let now = self.clamp(now);
        let Some(i) = self.index(id) else {
            if result != JobResult::OutcomeUnknown {
                return Err(Refusal::NoSuchRequest);
            }
            if !self.serves(runner, project) {
                return Err(Refusal::WrongRunner);
            }
            let project = project.to_owned();
            self.events.push(JobEvent::OutcomeUnknown {
                id,
                project,
                at: now,
            });
            return Ok(());
        };
        if self.entries[i].job.project != project
            || self.runner_for(&self.entries[i].job) != Some(runner)
        {
            return Err(Refusal::WrongRunner);
        }
        let entry = &mut self.entries[i];
        if entry.job.state != JobState::Claimed {
            return Err(Refusal::NoSuchRequest);
        }
        let project = entry.job.project.clone();
        let is_trust = matches!(entry.job.kind, JobKind::Trust { .. });
        let is_recipe = entry.job.kind.is_recipe();
        let event = match (&result, is_trust, is_recipe) {
            (JobResult::Trusted, true, false) => JobEvent::Trusted {
                id,
                project,
                at: now,
            },
            (JobResult::Applied, false, false) => JobEvent::Applied {
                id,
                project,
                at: now,
            },
            (JobResult::ApplyFailed(_), _, false) => JobEvent::ApplyFailed {
                id,
                project,
                at: now,
            },
            (JobResult::Ran, _, true) => JobEvent::Ran {
                id,
                project,
                at: now,
            },
            (JobResult::RecipeFailed(_), _, true) => JobEvent::RecipeFailed {
                id,
                project,
                at: now,
            },
            (JobResult::OutcomeUnknown, _, _) => JobEvent::OutcomeUnknown {
                id,
                project,
                at: now,
            },
            (JobResult::Trusted, ..)
            | (JobResult::Applied, ..)
            | (JobResult::ApplyFailed(_), ..)
            | (JobResult::Ran, ..)
            | (JobResult::RecipeFailed(_), ..)
            | (JobResult::Refused(_), ..)
            | (JobResult::PlanFailed(_), ..)
            | (JobResult::Declined, ..)
            | (JobResult::TimedOut, ..)
            | (JobResult::Killed, ..) => return Err(Refusal::ScopeMismatch),
        };
        entry.settle(result, now);
        self.events.push(event);
        Ok(())
    }

    /// Record a lost result whose id was never handed out, for `project`,
    /// which the runner must serve. Nothing but the event comes of it.
    pub fn finish_unissued(
        &mut self,
        now: SystemTime,
        runner: &str,
        project: &str,
    ) -> Result<(), Refusal> {
        let at = self.clamp(now);
        if !self.serves(runner, project) {
            return Err(Refusal::WrongRunner);
        }
        let project = project.to_owned();
        self.events.push(JobEvent::Unissued { project, at });
        Ok(())
    }

    /// Put a job that [`Jobs::finish`] just ended as `Trusted` back to
    /// `Claimed`. For the daemon's rollback when it cannot record the
    /// outcome; returns whether there was such a job.
    pub fn reopen_trusted(&mut self, id: u64) -> bool {
        let Some(i) = self.index(id) else {
            return false;
        };
        let entry = &mut self.entries[i];
        if entry.job.state != JobState::Done(JobResult::Trusted) {
            return false;
        }
        entry.job.state = JobState::Claimed;
        entry.done_at = None;
        true
    }

    /// End a `Claimed` job as `Refused` with `category` and no strike, as
    /// the daemon does when the trust it was claimed against has changed
    /// before the runner could finish. Returns whether there was such a job.
    pub fn refuse_claimed(&mut self, now: SystemTime, id: u64, category: &str) -> bool {
        let now = self.clamp(now);
        let Some(i) = self.index(id) else {
            return false;
        };
        let entry = &mut self.entries[i];
        if entry.job.state != JobState::Claimed {
            return false;
        }
        refuse_unstruck(entry, &mut self.events, now, category);
        true
    }

    /// The kill switch for one project. A job still waiting on a person is
    /// declined with the usual cooldown, so a tap a moment later cannot
    /// reopen it. An approval not yet claimed is voided. A claimed job is
    /// already running and is left to finish.
    pub fn kill(
        &mut self,
        now: SystemTime,
        gate: &mut Gate,
        policy: &Policy,
        project: &str,
    ) -> Result<(), Refusal> {
        let now = self.clamp(now);
        if !self.projects.contains_key(project) {
            return Err(Refusal::UnknownProject);
        }
        // A recipe shares no namespace with a project, so a recipe job whose
        // name equals the project's is not this project's to kill.
        for entry in self
            .entries
            .iter_mut()
            .filter(|e| e.job.project == project && !e.job.kind.is_recipe())
        {
            let id = entry.job.id;
            match &entry.job.state {
                JobState::Queued | JobState::Working { .. } => gate.release(Occupant::Job(id)),
                JobState::Waiting { .. } => {
                    gate.release(Occupant::Job(id));
                    gate.strike_at(now, policy);
                }
                JobState::Approved { .. } => {}
                JobState::Claimed | JobState::Done(_) => continue,
            }
            entry.settle(JobResult::Killed, now);
            self.events.push(JobEvent::Killed {
                id,
                project: entry.job.project.clone(),
                at: now,
            });
        }
        Ok(())
    }

    /// When [`Jobs::tick`] next has a job to end, as its `lapse_` functions
    /// count: none for one that is over.
    pub fn next_deadline(&self) -> Option<SystemTime> {
        self.entries
            .iter()
            .filter_map(|e| match &e.job.state {
                JobState::Queued | JobState::Working { .. } => Some(e.job.created + e.plan_timeout),
                JobState::Waiting { since, .. } => Some(*since + e.approval_ttl),
                JobState::Approved { .. } => {
                    Some(e.plan_at.unwrap_or(e.job.created) + e.max_plan_age)
                }
                JobState::Claimed => Some(e.claimed_at.unwrap_or(e.job.created) + e.claim_ttl),
                JobState::Done(_) => None,
            })
            .min()
    }

    /// Advance time. Each timeout is dated to when it actually lapsed, not
    /// to `now`, so a cooldown counts from the moment the person's chance to
    /// answer closed.
    ///
    /// - `Queued` or `Working` past `plan_timeout` from creation fails as
    ///   `plan_timeout`, with no strike: nobody was asked.
    /// - `Waiting` past the approval window times out, with a strike.
    /// - `Approved` and unclaimed past `max_plan_age` from the plan times
    ///   out, with no strike: the approver did answer.
    /// - `Claimed` with no result past `claim_ttl` from the claim ends as
    ///   `OutcomeUnknown`, with no strike.
    /// - A job that finished more than an hour ago is forgotten.
    pub fn tick(&mut self, now: SystemTime, gate: &mut Gate, policy: &Policy) {
        let now = self.clamp(now);
        for entry in &mut self.entries {
            if lapse_planning(entry, &mut self.events, gate, now)
                || lapse_approved(entry, &mut self.events, now)
                || lapse_claimed(entry, &mut self.events, now)
            {
                continue;
            }
            lapse_waiting(entry, &mut self.events, gate, policy, now);
        }
        self.prune(now);
    }

    pub fn job(&mut self, now: SystemTime, id: u64) -> Option<&Job> {
        self.clamp(now);
        self.entries.iter().find(|e| e.job.id == id).map(|e| &e.job)
    }

    /// The job to show as the current one: the unfinished job that holds the
    /// gate's slot (at most one exists), else the first approved or claimed
    /// one. Several recipes can be running at once, so this is a summary,
    /// not a census.
    pub fn active(&mut self, now: SystemTime) -> Option<&Job> {
        self.clamp(now);
        self.entries
            .iter()
            .find(|e| e.awaiting())
            .or_else(|| self.entries.iter().find(|e| e.running()))
            .map(|e| &e.job)
    }

    /// The job awaiting the approver's verdict, if any. The gate's single
    /// slot means at most one exists, however many recipes are running.
    pub fn waiting(&mut self, now: SystemTime) -> Option<&Job> {
        self.clamp(now);
        self.entries
            .iter()
            .find(|e| matches!(e.job.state, JobState::Waiting { .. }))
            .map(|e| &e.job)
    }
}

#[cfg(test)]
mod tests {
    use std::time::UNIX_EPOCH;

    use super::*;
    use crate::scope::{BaselineStatus, Counts, RecipeScope};

    const MIN: Duration = Duration::from_secs(60);

    struct Counter(u8);

    impl Entropy for Counter {
        fn fill(&mut self, buf: &mut [u8]) {
            for b in buf {
                *b = self.0;
                self.0 = self.0.wrapping_add(1);
            }
        }
    }

    fn t(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_800_000_000 + secs)
    }

    fn jobs() -> Jobs {
        let mut projects = BTreeMap::new();
        projects.insert("web".to_owned(), "runner-a".to_owned());
        projects.insert("db".to_owned(), "runner-b".to_owned());
        let mut jobs = Jobs::new(projects);
        let recipe = |runner: &str, parallel| RecipeInfo {
            runner: runner.to_owned(),
            parallel,
        };
        jobs.set_recipes(BTreeMap::from([
            ("backup".to_owned(), recipe("runner-a", false)),
            ("scan".to_owned(), recipe("runner-a", true)),
            ("report".to_owned(), recipe("runner-b", false)),
        ]));
        jobs
    }

    fn recipe_kind() -> JobKind {
        JobKind::Recipe {
            params: "level=3".into(),
        }
    }

    fn recipe_scope(name: &str) -> JobScope {
        JobScope::Recipe(RecipeScope {
            recipe: name.into(),
            definition: "a".repeat(64),
            args: "b".repeat(64),
            tree: None,
            runner_nonce: "c".repeat(64),
        })
    }

    fn trust_kind() -> JobKind {
        JobKind::Trust {
            archive_sha256: "a".repeat(64),
        }
    }

    fn apply_kind() -> JobKind {
        JobKind::Apply {
            manifest: "{}".into(),
            allow_destroy: false,
        }
    }

    fn trust_scope() -> JobScope {
        JobScope::Trust(TrustScope {
            runner_nonce: None,
            project: "web".into(),
            baseline: None,
            candidate: "a".repeat(64),
            diff: "b".repeat(64),
            schema: "c".repeat(64),
            policy_version: 1,
            files_changed: 1,
            lines_added: 1,
            lines_removed: 0,
            schema_changed: false,
        })
    }

    fn apply_scope() -> JobScope {
        JobScope::Apply(ApplyScope {
            project: "web".into(),
            revision: "a".repeat(64),
            schema: "b".repeat(64),
            manifest: "c".repeat(64),
            baseline_manifest: None,
            baseline_status: BaselineStatus::None,
            plan: "d".repeat(64),
            destructive: false,
            counts: Counts {
                create: 1,
                update: 0,
                replace: 0,
                delete: 0,
            },
            addresses: "e".repeat(64),
        })
    }

    fn revision(digest: char, schema: char) -> TrustedRevision {
        TrustedRevision {
            digest: digest.to_string().repeat(64),
            schema: schema.to_string().repeat(64),
        }
    }

    struct Rig {
        jobs: Jobs,
        gate: Gate,
        policy: Policy,
        entropy: Counter,
    }

    impl Rig {
        fn new() -> Rig {
            Rig {
                jobs: jobs(),
                gate: Gate::new(),
                policy: Policy::default(),
                entropy: Counter(0),
            }
        }

        fn request(&mut self, now: SystemTime, id: u64, kind: JobKind) -> Result<Job, Refusal> {
            self.jobs.request(
                now,
                &mut self.gate,
                &self.policy,
                &mut self.entropy,
                id,
                "web",
                kind,
                "change the thing",
            )
        }

        /// Submits `scope`. An apply's project is first trusted at the
        /// scope's revision, unless the test already set its trust.
        fn submit(&mut self, now: SystemTime, id: u64, scope: JobScope) -> Result<(), Refusal> {
            if let JobScope::Apply(a) = &scope
                && !self.jobs.trusted.contains_key(&a.project)
            {
                self.jobs.set_trusted(
                    &a.project,
                    Some(TrustedRevision {
                        digest: a.revision.clone(),
                        schema: a.schema.clone(),
                    }),
                );
            }
            self.jobs.submit(
                now,
                &mut self.gate,
                "runner-a",
                id,
                scope,
                &mut self.entropy,
            )
        }

        fn request_recipe(&mut self, now: SystemTime, id: u64, name: &str) -> Result<Job, Refusal> {
            self.jobs.request(
                now,
                &mut self.gate,
                &self.policy,
                &mut self.entropy,
                id,
                name,
                recipe_kind(),
                "run the recipe",
            )
        }

        /// Takes a recipe served by `runner-a` from request to `Approved`,
        /// starting at `from` seconds and using four more.
        fn approved_recipe(&mut self, from: u64, id: u64, name: &str) -> Result<(), Refusal> {
            self.request_recipe(t(from), id, name)?;
            let job = self.jobs.poll(t(from + 1), &mut self.gate, "runner-a");
            assert_eq!(job.map(|j| j.id), Some(id), "polled the job just filed");
            let scope = recipe_scope(name);
            self.jobs
                .submit(
                    t(from + 2),
                    &mut self.gate,
                    "runner-a",
                    id,
                    scope.clone(),
                    &mut self.entropy,
                )
                .unwrap();
            let nonce = self.nonce(id);
            self.approve(t(from + 3), id, &nonce, &scope)
        }

        /// [`Rig::approved_recipe`], then the runner claims it at `from + 4`,
        /// so the recipe is running and the next one can leave `Queued`.
        fn running_recipe(&mut self, from: u64, id: u64, name: &str) {
            self.approved_recipe(from, id, name).unwrap();
            self.jobs.claim(t(from + 4), "runner-a", id).unwrap();
        }

        fn nonce(&mut self, id: u64) -> String {
            match &self.jobs.job(t(0), id).unwrap().state {
                JobState::Waiting { nonce, .. } => nonce.clone(),
                other => panic!("not waiting: {other:?}"),
            }
        }

        /// Request, poll and submit; leaves the job Waiting.
        fn waiting(&mut self, id: u64, kind: JobKind, scope: JobScope) -> String {
            self.request(t(0), id, kind).unwrap();
            self.jobs.poll(t(1), &mut self.gate, "runner-a").unwrap();
            self.submit(t(2), id, scope).unwrap();
            self.nonce(id)
        }

        fn approve(
            &mut self,
            now: SystemTime,
            id: u64,
            nonce: &str,
            s: &JobScope,
        ) -> Result<(), Refusal> {
            self.jobs
                .approve(now, &mut self.gate, &self.policy, id, nonce, s)
        }

        fn tick(&mut self, now: SystemTime) {
            self.jobs.tick(now, &mut self.gate, &self.policy);
        }

        fn state(&mut self, id: u64) -> JobState {
            self.jobs.job(t(0), id).unwrap().state.clone()
        }
    }

    #[test]
    fn request_occupies_the_gate() {
        let mut r = Rig::new();
        let job = r.request(t(0), 7, trust_kind()).unwrap();
        assert_eq!(job.state, JobState::Queued);
        assert_eq!(job.id, 7);
        assert_eq!(job.match_code.split('-').count(), 2);
        assert_eq!(r.gate.busy(), Some(Occupant::Job(7)));
        assert_eq!(
            r.jobs.take_events(),
            vec![JobEvent::Requested {
                id: 7,
                project: "web".into(),
                kind: "trust",
                reason: "change the thing".into(),
                at: t(0),
            }]
        );
        assert_eq!(r.request(t(1), 8, trust_kind()), Err(Refusal::Busy));
    }

    #[test]
    fn unknown_project_is_refused() {
        let mut r = Rig::new();
        let res = r.jobs.request(
            t(0),
            &mut r.gate,
            &r.policy,
            &mut r.entropy,
            1,
            "nope",
            trust_kind(),
            "why",
        );
        assert_eq!(res, Err(Refusal::UnknownProject));
        assert_eq!(r.gate.busy(), None);
        assert!(r.jobs.take_events().is_empty());
        let res = r.jobs.request(
            t(0),
            &mut r.gate,
            &r.policy,
            &mut r.entropy,
            1,
            "web",
            trust_kind(),
            "  ",
        );
        assert_eq!(res, Err(Refusal::NoReason));
    }

    #[test]
    fn poll_assigns_only_to_the_projects_runner() {
        let mut r = Rig::new();
        r.request(t(0), 1, trust_kind()).unwrap();
        r.jobs.take_events();
        assert!(r.jobs.poll(t(1), &mut r.gate, "runner-b").is_none());
        assert!(r.jobs.poll(t(1), &mut r.gate, "stranger").is_none());
        assert_eq!(r.state(1), JobState::Queued);
        let job = r.jobs.poll(t(2), &mut r.gate, "runner-a").unwrap();
        assert_eq!(
            job.state,
            JobState::Working {
                runner: "runner-a".into()
            }
        );
        assert!(r.jobs.poll(t(3), &mut r.gate, "runner-b").is_none());
        assert_eq!(
            r.jobs.take_events(),
            vec![JobEvent::Started {
                id: 1,
                project: "web".into(),
                kind: "trust",
                at: t(2),
            }]
        );
        assert_eq!(
            r.jobs.submit(
                t(3),
                &mut r.gate,
                "runner-b",
                1,
                trust_scope(),
                &mut r.entropy
            ),
            Err(Refusal::WrongRunner)
        );
    }

    #[test]
    fn submit_moves_to_waiting_with_fresh_nonce() {
        let mut r = Rig::new();
        r.request(t(0), 1, trust_kind()).unwrap();
        assert_eq!(
            r.submit(t(1), 1, trust_scope()),
            Err(Refusal::NoSuchRequest),
            "not yet polled"
        );
        r.jobs.poll(t(1), &mut r.gate, "runner-a").unwrap();
        r.jobs.take_events();
        r.submit(t(2), 1, trust_scope()).unwrap();
        let nonce = r.nonce(1);
        assert_eq!(nonce.len(), 64);
        match r.state(1) {
            JobState::Waiting { scope, since, .. } => {
                assert_eq!(scope, trust_scope());
                assert_eq!(since, t(2));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(r.gate.busy(), Some(Occupant::Job(1)));
        assert_eq!(
            r.jobs.take_events(),
            vec![JobEvent::Waiting {
                id: 1,
                project: "web".into(),
                kind: "trust",
                at: t(2),
            }]
        );
        assert_eq!(r.jobs.waiting(t(3)).map(|j| j.id), Some(1));
    }

    #[test]
    fn malformed_or_mismatched_scope_is_refused_at_submit() {
        let mut r = Rig::new();
        r.request(t(0), 1, trust_kind()).unwrap();
        r.jobs.poll(t(1), &mut r.gate, "runner-a").unwrap();
        let JobScope::Trust(mut bad) = trust_scope() else {
            unreachable!()
        };
        bad.project = "web\nbaseline=none".into();
        assert_eq!(
            r.submit(t(2), 1, JobScope::Trust(bad)),
            Err(Refusal::MalformedScope)
        );
        assert_eq!(
            r.submit(t(2), 1, apply_scope()),
            Err(Refusal::ScopeMismatch)
        );
    }

    #[test]
    fn second_submit_is_scope_frozen() {
        let mut r = Rig::new();
        r.waiting(1, trust_kind(), trust_scope());
        let before = r.state(1);
        let JobScope::Trust(mut other) = trust_scope() else {
            unreachable!()
        };
        other.diff = "f".repeat(64);
        assert_eq!(
            r.submit(t(3), 1, JobScope::Trust(other)),
            Err(Refusal::ScopeFrozen)
        );
        assert_eq!(r.state(1), before);
    }

    #[test]
    fn approve_with_wrong_nonce_is_refused() {
        let mut r = Rig::new();
        r.waiting(1, trust_kind(), trust_scope());
        r.jobs.take_events();
        let bad = "0".repeat(64);
        assert_eq!(
            r.approve(t(3), 1, &bad, &trust_scope()),
            Err(Refusal::NonceMismatch)
        );
        assert!(matches!(r.state(1), JobState::Waiting { .. }));
        assert_eq!(r.gate.busy(), Some(Occupant::Job(1)));
        assert!(r.jobs.take_events().is_empty());
    }

    #[test]
    fn approve_with_changed_scope_is_refused() {
        let mut r = Rig::new();
        let nonce = r.waiting(1, trust_kind(), trust_scope());
        let JobScope::Trust(mut other) = trust_scope() else {
            unreachable!()
        };
        other.lines_added = 99;
        assert_eq!(
            r.approve(t(3), 1, &nonce, &JobScope::Trust(other)),
            Err(Refusal::ScopeMismatch)
        );
        assert_eq!(
            r.approve(t(3), 1, &nonce, &apply_scope()),
            Err(Refusal::ScopeMismatch),
            "wrong kind"
        );
        assert!(matches!(r.state(1), JobState::Waiting { .. }));
    }

    #[test]
    fn approve_twice_is_refused() {
        let mut r = Rig::new();
        let nonce = r.waiting(1, trust_kind(), trust_scope());
        r.jobs.take_events();
        r.approve(t(3), 1, &nonce, &trust_scope()).unwrap();
        assert_eq!(
            r.state(1),
            JobState::Approved {
                scope: trust_scope()
            }
        );
        assert_eq!(r.gate.busy(), None, "approved jobs free the slot");
        assert_eq!(
            r.jobs.take_events(),
            vec![JobEvent::Approved {
                id: 1,
                project: "web".into(),
                at: t(3),
            }]
        );
        assert_eq!(
            r.approve(t(4), 1, &nonce, &trust_scope()),
            Err(Refusal::NoSuchRequest)
        );
        assert!(r.jobs.take_events().is_empty());
    }

    #[test]
    fn claim_is_single_use() {
        let mut r = Rig::new();
        let nonce = r.waiting(1, trust_kind(), trust_scope());
        r.approve(t(3), 1, &nonce, &trust_scope()).unwrap();
        assert_eq!(r.jobs.claim(t(4), "runner-b", 1), Err(Refusal::WrongRunner));
        let again = r.jobs.poll(t(4), &mut r.gate, "runner-a").unwrap();
        assert!(matches!(again.state, JobState::Approved { .. }));
        assert_eq!(r.jobs.claim(t(5), "runner-a", 1), Ok(trust_scope()));
        assert_eq!(r.state(1), JobState::Claimed);
        assert_eq!(
            r.jobs.claim(t(6), "runner-a", 1),
            Err(Refusal::AlreadyClaimed)
        );
        assert!(r.jobs.poll(t(7), &mut r.gate, "runner-a").is_none());
    }

    #[test]
    fn kill_voids_unclaimed_approval() {
        let mut r = Rig::new();
        let nonce = r.waiting(1, trust_kind(), trust_scope());
        r.approve(t(3), 1, &nonce, &trust_scope()).unwrap();
        r.jobs.take_events();
        r.jobs.kill(t(4), &mut r.gate, &r.policy, "web").unwrap();
        assert_eq!(r.state(1), JobState::Done(JobResult::Killed));
        assert_eq!(
            r.jobs.claim(t(5), "runner-a", 1),
            Err(Refusal::NoSuchRequest)
        );
        assert_eq!(r.gate.strikes, 0, "the verdict was already given");
        assert_eq!(
            r.jobs.take_events(),
            vec![JobEvent::Killed {
                id: 1,
                project: "web".into(),
                at: t(4),
            }]
        );
        assert_eq!(
            r.jobs.kill(t(4), &mut r.gate, &r.policy, "nope"),
            Err(Refusal::UnknownProject)
        );
    }

    #[test]
    fn kill_while_waiting_strikes_and_frees_the_slot() {
        let mut r = Rig::new();
        r.waiting(1, trust_kind(), trust_scope());
        r.jobs.kill(t(4), &mut r.gate, &r.policy, "web").unwrap();
        assert_eq!(r.state(1), JobState::Done(JobResult::Killed));
        assert_eq!(r.gate.busy(), None);
        assert_eq!(r.gate.strikes, 1);
        assert_eq!(r.gate.cooldown_until, Some(t(4) + 5 * MIN));
    }

    #[test]
    fn kill_leaves_claimed_job_running() {
        let mut r = Rig::new();
        let nonce = r.waiting(1, apply_kind(), apply_scope());
        r.approve(t(3), 1, &nonce, &apply_scope()).unwrap();
        r.jobs.claim(t(4), "runner-a", 1).unwrap();
        r.jobs.take_events();
        r.jobs.kill(t(5), &mut r.gate, &r.policy, "web").unwrap();
        assert_eq!(r.state(1), JobState::Claimed);
        assert!(r.jobs.take_events().is_empty());
        assert_eq!(r.request(t(6), 2, trust_kind()), Err(Refusal::Busy));
        r.jobs
            .finish(t(7), "runner-a", "web", 1, JobResult::Applied)
            .unwrap();
        assert_eq!(r.state(1), JobState::Done(JobResult::Applied));
        assert_eq!(
            r.jobs.take_events(),
            vec![JobEvent::Applied {
                id: 1,
                project: "web".into(),
                at: t(7),
            }]
        );
        assert!(r.request(t(8), 2, trust_kind()).is_ok());
    }

    #[test]
    fn late_submit_after_kill_is_refused() {
        let mut r = Rig::new();
        r.request(t(0), 1, trust_kind()).unwrap();
        r.jobs.poll(t(1), &mut r.gate, "runner-a").unwrap();
        r.jobs.kill(t(2), &mut r.gate, &r.policy, "web").unwrap();
        assert_eq!(r.gate.strikes, 0, "nobody was asked yet");
        assert_eq!(r.gate.busy(), None);
        assert_eq!(
            r.submit(t(3), 1, trust_scope()),
            Err(Refusal::NoSuchRequest)
        );
        assert_eq!(
            r.jobs.refuse(
                t(3),
                &mut r.gate,
                "runner-a",
                1,
                JobResult::Refused(failure("x"))
            ),
            Err(Refusal::NoSuchRequest)
        );
        assert_eq!(r.state(1), JobState::Done(JobResult::Killed));
    }

    fn failure(category: &str) -> Failure {
        Failure {
            category: category.into(),
            addresses: vec![],
            detail: None,
            errors: Vec::new(),
        }
    }

    #[test]
    fn refuse_ends_the_job_without_strike() {
        let mut r = Rig::new();
        r.request(t(0), 1, trust_kind()).unwrap();
        r.jobs.poll(t(1), &mut r.gate, "runner-a").unwrap();
        r.jobs.take_events();
        r.jobs
            .refuse(
                t(2),
                &mut r.gate,
                "runner-a",
                1,
                JobResult::PlanFailed(failure("tf_error")),
            )
            .unwrap();
        assert_eq!(r.gate.busy(), None);
        assert_eq!(r.gate.strikes, 0);
        assert_eq!(
            r.jobs.take_events(),
            vec![JobEvent::Refused {
                id: 1,
                project: "web".into(),
                category: "tf_error".into(),
                at: t(2),
            }]
        );
    }

    #[test]
    fn planning_timeout_is_plan_failed_without_strike() {
        let mut r = Rig::new();
        r.request(t(0), 1, trust_kind()).unwrap();
        r.jobs.poll(t(1), &mut r.gate, "runner-a").unwrap();
        r.jobs.take_events();
        r.tick(t(9 * 60));
        assert!(matches!(r.state(1), JobState::Working { .. }));
        r.tick(t(11 * 60));
        assert_eq!(
            r.state(1),
            JobState::Done(JobResult::PlanFailed(failure("plan_timeout")))
        );
        assert_eq!(r.gate.busy(), None);
        assert_eq!(r.gate.strikes, 0);
        assert_eq!(r.gate.cooldown_until, None);
        assert_eq!(
            r.jobs.take_events(),
            vec![JobEvent::Refused {
                id: 1,
                project: "web".into(),
                category: "plan_timeout".into(),
                at: t(10 * 60),
            }]
        );
        assert_eq!(
            r.submit(t(11 * 60), 1, trust_scope()),
            Err(Refusal::NoSuchRequest)
        );
    }

    #[test]
    fn approval_timeout_strikes() {
        let mut r = Rig::new();
        r.waiting(1, trust_kind(), trust_scope());
        r.jobs.take_events();
        r.tick(t(2) + 4 * MIN);
        assert!(matches!(r.state(1), JobState::Waiting { .. }));
        r.tick(t(2) + 6 * MIN);
        assert_eq!(r.state(1), JobState::Done(JobResult::TimedOut));
        assert_eq!(r.gate.busy(), None);
        assert_eq!(r.gate.strikes, 1);
        assert_eq!(r.gate.cooldown_until, Some(t(2) + 10 * MIN));
        assert_eq!(
            r.jobs.take_events(),
            vec![JobEvent::TimedOut {
                id: 1,
                project: "web".into(),
                at: t(2) + 5 * MIN,
            }]
        );
    }

    #[test]
    fn decline_strikes_and_frees_the_slot() {
        let mut r = Rig::new();
        r.waiting(1, trust_kind(), trust_scope());
        r.jobs.take_events();
        r.jobs.decline(t(3), &mut r.gate, &r.policy, 1).unwrap();
        assert_eq!(r.state(1), JobState::Done(JobResult::Declined));
        assert_eq!(r.gate.busy(), None);
        assert_eq!(r.gate.strikes, 1);
        assert_eq!(
            r.jobs.take_events(),
            vec![JobEvent::Declined {
                id: 1,
                project: "web".into(),
                at: t(3),
            }]
        );
        assert_eq!(
            r.jobs.decline(t(4), &mut r.gate, &r.policy, 1),
            Err(Refusal::NoSuchRequest)
        );
    }

    #[test]
    fn approved_but_unclaimed_expires_at_max_plan_age() {
        let mut r = Rig::new();
        let nonce = r.waiting(1, apply_kind(), apply_scope());
        r.approve(t(3), 1, &nonce, &apply_scope()).unwrap();
        r.jobs.take_events();
        r.tick(t(2) + 14 * MIN);
        assert!(matches!(r.state(1), JobState::Approved { .. }));
        r.tick(t(2) + 16 * MIN);
        assert_eq!(r.state(1), JobState::Done(JobResult::TimedOut));
        assert_eq!(r.gate.strikes, 0);
        assert_eq!(
            r.jobs.claim(t(2) + 17 * MIN, "runner-a", 1),
            Err(Refusal::NoSuchRequest)
        );
        assert_eq!(
            r.jobs.take_events(),
            vec![JobEvent::TimedOut {
                id: 1,
                project: "web".into(),
                at: t(2) + 15 * MIN,
            }]
        );
    }

    #[test]
    fn apply_plan_older_than_max_age_cannot_be_approved() {
        let mut r = Rig::new();
        r.policy.approval_ttl = 30 * MIN;
        let nonce = r.waiting(1, apply_kind(), apply_scope());
        assert_eq!(
            r.approve(t(2) + 16 * MIN, 1, &nonce, &apply_scope()),
            Err(Refusal::PlanTooOld)
        );
        assert_eq!(
            r.state(1),
            JobState::Done(JobResult::Refused(failure("plan_too_old")))
        );
        assert_eq!(r.gate.busy(), None);
        assert_eq!(r.gate.strikes, 0);
        let mut r = Rig::new();
        r.policy.approval_ttl = 30 * MIN;
        let nonce = r.waiting(1, apply_kind(), apply_scope());
        assert!(
            r.approve(t(2) + 14 * MIN, 1, &nonce, &apply_scope())
                .is_ok()
        );
    }

    #[test]
    fn approve_after_the_approval_window_is_refused() {
        let mut r = Rig::new();
        let nonce = r.waiting(1, trust_kind(), trust_scope());
        assert_eq!(
            r.approve(t(2) + 6 * MIN, 1, &nonce, &trust_scope()),
            Err(Refusal::NoSuchRequest)
        );
    }

    #[test]
    fn finish_unknown_id_with_outcome_unknown_is_recorded() {
        let mut r = Rig::new();
        r.jobs
            .finish(t(1), "runner-a", "web", 99, JobResult::OutcomeUnknown)
            .unwrap();
        assert_eq!(
            r.jobs.take_events(),
            vec![JobEvent::OutcomeUnknown {
                id: 99,
                project: "web".into(),
                at: t(1),
            }]
        );
        assert!(r.jobs.job(t(1), 99).is_none());
        assert_eq!(
            r.jobs
                .finish(t(2), "runner-a", "web", 99, JobResult::Applied),
            Err(Refusal::NoSuchRequest)
        );
        assert_eq!(
            r.jobs
                .finish(t(2), "stranger", "web", 99, JobResult::OutcomeUnknown),
            Err(Refusal::WrongRunner)
        );
    }

    #[test]
    fn ssh_request_blocks_job_request() {
        let mut r = Rig::new();
        r.gate.admit(t(0), &r.policy, Occupant::Ssh(5)).unwrap();
        assert_eq!(r.request(t(1), 6, trust_kind()), Err(Refusal::Busy));
        assert!(r.jobs.take_events().is_empty());
    }

    #[test]
    fn ssh_request_is_allowed_while_an_apply_runs() {
        let mut r = Rig::new();
        let nonce = r.waiting(1, apply_kind(), apply_scope());
        r.approve(t(3), 1, &nonce, &apply_scope()).unwrap();
        r.jobs.claim(t(4), "runner-a", 1).unwrap();
        assert!(r.gate.admit(t(5), &r.policy, Occupant::Ssh(5)).is_ok());
    }

    #[test]
    fn trust_with_stale_baseline_is_refused() {
        let mut r = Rig::new();
        r.jobs.set_trusted("web", Some(revision('9', '8')));
        let nonce = r.waiting(1, trust_kind(), trust_scope());
        r.jobs.take_events();
        assert_eq!(
            r.approve(t(3), 1, &nonce, &trust_scope()),
            Err(Refusal::StaleBaseline)
        );
        assert_eq!(
            r.state(1),
            JobState::Done(JobResult::Refused(failure("stale_baseline")))
        );
        assert_eq!(r.gate.busy(), None);
        assert_eq!(r.gate.strikes, 0);
        assert_eq!(
            r.jobs.take_events(),
            vec![JobEvent::Refused {
                id: 1,
                project: "web".into(),
                category: "stale_baseline".into(),
                at: t(3),
            }]
        );
        r.jobs.set_trusted("web", None);
        let nonce = r.waiting(2, trust_kind(), trust_scope());
        assert!(r.approve(t(3), 2, &nonce, &trust_scope()).is_ok());
    }

    #[test]
    fn trust_claim_after_baseline_change_is_refused() {
        let mut r = Rig::new();
        let nonce = r.waiting(1, trust_kind(), trust_scope());
        r.approve(t(3), 1, &nonce, &trust_scope()).unwrap();
        r.jobs.set_trusted("web", Some(revision('9', '8')));
        r.jobs.take_events();
        assert_eq!(
            r.jobs.claim(t(4), "runner-a", 1),
            Err(Refusal::StaleBaseline)
        );
        assert_eq!(
            r.state(1),
            JobState::Done(JobResult::Refused(failure("stale_baseline")))
        );
        assert_eq!(r.gate.strikes, 0);
        assert_eq!(
            r.jobs.claim(t(5), "runner-a", 1),
            Err(Refusal::NoSuchRequest)
        );
        assert_eq!(r.jobs.take_events().len(), 1);
    }

    /// A trust with no baseline over a project that already trusts
    /// something stands only while that something is still what is trusted.
    #[test]
    fn a_trust_that_replaces_stands_only_while_what_it_replaces_is_trusted() {
        let trusted = |r: &mut Rig, d| r.jobs.set_trusted("web", Some(revision(d, '8')));
        let waiting = |replaces: Option<char>| {
            let mut r = Rig::new();
            r.jobs.set_trusted("web", Some(revision('9', '8')));
            let nonce = r.waiting(1, trust_kind(), trust_scope());
            if let Some(d) = replaces {
                r.jobs.set_replaces(1, d.to_string().repeat(64));
            }
            (r, nonce)
        };
        for replaces in [None, Some('7')] {
            let (mut r, nonce) = waiting(replaces);
            assert_eq!(
                r.approve(t(3), 1, &nonce, &trust_scope()),
                Err(Refusal::StaleBaseline),
                "{replaces:?}"
            );
        }

        let (mut r, nonce) = waiting(Some('9'));
        r.approve(t(3), 1, &nonce, &trust_scope()).unwrap();
        // It is saved with the job.
        let text = serde_json::to_string(&r.jobs.snapshot()).unwrap();
        assert!(text.contains("\"replaces\""), "{text}");
        assert_eq!(r.jobs.replaces(1), Some("9".repeat(64).as_str()));
        r.jobs.claim(t(4), "runner-a", 1).unwrap();

        let (mut r, nonce) = waiting(Some('9'));
        r.approve(t(3), 1, &nonce, &trust_scope()).unwrap();
        trusted(&mut r, '7');
        assert_eq!(
            r.jobs.claim(t(4), "runner-a", 1),
            Err(Refusal::StaleBaseline)
        );
    }

    #[test]
    fn apply_submit_against_another_revision_is_refused_untrusted() {
        for trusted in [None, Some(revision('9', 'b')), Some(revision('a', '9'))] {
            let mut r = Rig::new();
            r.jobs.set_trusted("web", trusted.clone());
            r.request(t(0), 1, apply_kind()).unwrap();
            r.jobs.poll(t(1), &mut r.gate, "runner-a").unwrap();
            r.jobs.take_events();
            assert_eq!(
                r.submit(t(2), 1, apply_scope()),
                Err(Refusal::Untrusted),
                "{trusted:?}"
            );
            assert_eq!(
                r.state(1),
                JobState::Done(JobResult::Refused(failure("untrusted")))
            );
            assert_eq!(r.gate.busy(), None, "the slot is given back");
            assert_eq!(r.gate.strikes, 0);
            assert_eq!(
                r.jobs.take_events(),
                vec![JobEvent::Refused {
                    id: 1,
                    project: "web".into(),
                    category: "untrusted".into(),
                    at: t(2),
                }]
            );
        }
    }

    #[test]
    fn apply_approve_after_untrust_is_refused_untrusted() {
        let mut r = Rig::new();
        let nonce = r.waiting(1, apply_kind(), apply_scope());
        r.jobs.set_trusted("web", None);
        r.jobs.take_events();
        assert_eq!(
            r.approve(t(3), 1, &nonce, &apply_scope()),
            Err(Refusal::Untrusted)
        );
        assert_eq!(
            r.state(1),
            JobState::Done(JobResult::Refused(failure("untrusted")))
        );
        assert_eq!(r.gate.busy(), None);
        assert_eq!(r.gate.strikes, 0);
        assert_eq!(r.jobs.take_events().len(), 1);
    }

    #[test]
    fn apply_claim_after_untrust_is_refused_untrusted() {
        let mut r = Rig::new();
        let nonce = r.waiting(1, apply_kind(), apply_scope());
        r.approve(t(3), 1, &nonce, &apply_scope()).unwrap();
        r.jobs.set_trusted("web", Some(revision('9', 'b')));
        r.jobs.take_events();
        assert_eq!(r.jobs.claim(t(4), "runner-a", 1), Err(Refusal::Untrusted));
        assert_eq!(
            r.state(1),
            JobState::Done(JobResult::Refused(failure("untrusted")))
        );
        assert_eq!(
            r.jobs.claim(t(5), "runner-a", 1),
            Err(Refusal::NoSuchRequest)
        );
        assert_eq!(r.jobs.take_events().len(), 1);
    }

    #[test]
    fn the_next_deadline_follows_a_job_through_its_states() {
        let mut r = Rig::new();
        assert_eq!(r.jobs.next_deadline(), None);
        r.request(t(0), 1, apply_kind()).unwrap();
        let planning = t(0) + r.policy.plan_timeout;
        assert_eq!(r.jobs.next_deadline(), Some(planning));
        r.jobs.poll(t(1), &mut r.gate, "runner-a").unwrap();
        assert_eq!(r.jobs.next_deadline(), Some(planning));
        r.submit(t(2), 1, apply_scope()).unwrap();
        assert_eq!(r.jobs.next_deadline(), Some(t(2) + r.policy.approval_ttl));
        let nonce = r.nonce(1);
        r.approve(t(3), 1, &nonce, &apply_scope()).unwrap();
        assert_eq!(r.jobs.next_deadline(), Some(t(2) + r.policy.max_plan_age));
        r.jobs.claim(t(4), "runner-a", 1).unwrap();
        assert_eq!(r.jobs.next_deadline(), Some(t(4) + r.policy.claim_ttl));
        r.jobs
            .finish(t(5), "runner-a", "web", 1, JobResult::Applied)
            .unwrap();
        assert_eq!(r.jobs.next_deadline(), None);
    }

    /// What a host that sleeps until the deadline relies on: a tick at that
    /// very moment leaves none that is due.
    #[test]
    fn a_tick_at_the_deadline_leaves_no_deadline_due() {
        for stage in 0..5 {
            let mut r = Rig::new();
            r.request(t(0), 1, apply_kind()).unwrap();
            if stage > 0 {
                r.jobs.poll(t(1), &mut r.gate, "runner-a").unwrap();
            }
            if stage > 1 {
                r.submit(t(2), 1, apply_scope()).unwrap();
            }
            if stage > 2 {
                let nonce = r.nonce(1);
                r.approve(t(3), 1, &nonce, &apply_scope()).unwrap();
            }
            if stage > 3 {
                r.jobs.claim(t(4), "runner-a", 1).unwrap();
            }
            let due = r.jobs.next_deadline().expect("a job in progress");
            let policy = r.policy.clone();
            r.jobs.tick(due, &mut r.gate, &policy);
            let next = r.jobs.next_deadline();
            assert!(next.is_none_or(|n| n > due), "stage {stage}: {next:?}");
        }
    }

    #[test]
    fn claimed_job_lapses_to_outcome_unknown_after_claim_ttl() {
        let mut r = Rig::new();
        let nonce = r.waiting(1, apply_kind(), apply_scope());
        r.approve(t(3), 1, &nonce, &apply_scope()).unwrap();
        r.jobs.claim(t(4), "runner-a", 1).unwrap();
        r.jobs.take_events();
        let ttl = r.policy.claim_ttl;
        assert_eq!(ttl, Duration::from_secs(3 * 60 * 60), "the default");

        // Just inside the limit nothing happens, and a new job is busy.
        let policy = r.policy.clone();
        r.jobs.tick(t(4) + ttl - MIN, &mut r.gate, &policy);
        assert_eq!(r.state(1), JobState::Claimed);
        assert_eq!(
            r.request(t(4) + ttl - MIN, 2, apply_kind()).unwrap_err(),
            Refusal::Busy
        );

        r.jobs.tick(t(4) + ttl + MIN, &mut r.gate, &policy);
        assert_eq!(r.state(1), JobState::Done(JobResult::OutcomeUnknown));
        assert_eq!(
            r.jobs.take_events(),
            vec![JobEvent::OutcomeUnknown {
                id: 1,
                project: "web".into(),
                at: t(4) + ttl,
            }]
        );
        assert_eq!(r.gate.strikes, 0);
        // The one-job rule is free again, and a late finish is refused.
        r.request(t(4) + ttl + MIN, 2, apply_kind()).unwrap();
        assert_eq!(
            r.jobs
                .finish(t(4) + ttl + MIN, "runner-a", "web", 1, JobResult::Applied),
            Err(Refusal::NoSuchRequest)
        );
    }

    #[test]
    fn claim_ttl_counts_from_the_claim_not_the_request() {
        let mut r = Rig::new();
        r.policy.claim_ttl = 10 * MIN;
        let nonce = r.waiting(1, apply_kind(), apply_scope());
        r.approve(t(3), 1, &nonce, &apply_scope()).unwrap();
        r.jobs.claim(t(2) + 9 * MIN, "runner-a", 1).unwrap();
        let policy = r.policy.clone();
        r.jobs.tick(t(2) + 15 * MIN, &mut r.gate, &policy);
        assert_eq!(
            r.state(1),
            JobState::Claimed,
            "only 6 minutes since the claim"
        );
        r.jobs.tick(t(2) + 20 * MIN, &mut r.gate, &policy);
        assert_eq!(r.state(1), JobState::Done(JobResult::OutcomeUnknown));
    }

    #[test]
    fn claim_after_max_plan_age_without_tick_is_refused() {
        let mut r = Rig::new();
        let nonce = r.waiting(1, apply_kind(), apply_scope());
        r.approve(t(3), 1, &nonce, &apply_scope()).unwrap();
        r.jobs.take_events();
        assert_eq!(
            r.jobs.claim(t(2) + 16 * MIN, "runner-a", 1),
            Err(Refusal::PlanTooOld)
        );
        assert_eq!(r.state(1), JobState::Done(JobResult::TimedOut));
        assert_eq!(r.gate.strikes, 0);
        assert_eq!(
            r.jobs.take_events(),
            vec![JobEvent::TimedOut {
                id: 1,
                project: "web".into(),
                at: t(2) + 15 * MIN,
            }]
        );
        let mut r = Rig::new();
        let nonce = r.waiting(1, apply_kind(), apply_scope());
        r.approve(t(3), 1, &nonce, &apply_scope()).unwrap();
        assert!(
            r.jobs
                .poll(t(2) + 16 * MIN, &mut r.gate, "runner-a")
                .is_none()
        );
        assert_eq!(r.state(1), JobState::Done(JobResult::TimedOut));
    }

    #[test]
    fn submit_after_plan_timeout_without_tick_is_refused() {
        let mut r = Rig::new();
        r.request(t(0), 1, trust_kind()).unwrap();
        r.jobs.poll(t(1), &mut r.gate, "runner-a").unwrap();
        r.jobs.take_events();
        assert_eq!(
            r.submit(t(11 * 60), 1, trust_scope()),
            Err(Refusal::NoSuchRequest)
        );
        assert_eq!(
            r.state(1),
            JobState::Done(JobResult::PlanFailed(failure("plan_timeout")))
        );
        assert_eq!(r.gate.busy(), None);
        assert_eq!(r.gate.strikes, 0);
        assert_eq!(r.jobs.take_events().len(), 1);

        let mut r = Rig::new();
        r.request(t(0), 1, trust_kind()).unwrap();
        assert!(r.jobs.poll(t(11 * 60), &mut r.gate, "runner-a").is_none());
        assert_eq!(r.gate.busy(), None);
        assert!(matches!(
            r.state(1),
            JobState::Done(JobResult::PlanFailed(_))
        ));
    }

    #[test]
    fn one_runner_serves_two_projects() {
        // "db" sorts first, so a lookup that takes only the runner's first
        // project would serve "db" jobs and miss "web" ones.
        let mut projects = BTreeMap::new();
        projects.insert("web".to_owned(), "shared".to_owned());
        projects.insert("db".to_owned(), "shared".to_owned());
        let mut r = Rig::new();
        r.jobs = Jobs::new(projects);
        for (now, id, project) in [(0, 1, "db"), (2, 2, "web")] {
            r.jobs
                .request(
                    t(now),
                    &mut r.gate,
                    &r.policy,
                    &mut r.entropy,
                    id,
                    project,
                    trust_kind(),
                    "why",
                )
                .unwrap();
            if id == 1 {
                r.jobs.kill(t(1), &mut r.gate, &r.policy, "db").unwrap();
            }
        }
        assert_eq!(
            r.jobs.poll(t(3), &mut r.gate, "shared").map(|j| j.id),
            Some(2)
        );
        r.jobs
            .finish(t(4), "shared", "web", 99, JobResult::OutcomeUnknown)
            .unwrap();
        r.jobs
            .finish(t(4), "shared", "db", 98, JobResult::OutcomeUnknown)
            .unwrap();
        assert_eq!(
            r.jobs
                .finish(t(4), "shared", "other", 97, JobResult::OutcomeUnknown),
            Err(Refusal::WrongRunner)
        );
    }

    #[test]
    fn finish_for_another_projects_job_is_wrong_runner() {
        let mut r = Rig::new();
        let nonce = r.waiting(1, apply_kind(), apply_scope());
        r.approve(t(3), 1, &nonce, &apply_scope()).unwrap();
        r.jobs.claim(t(4), "runner-a", 1).unwrap();
        assert_eq!(
            r.jobs.finish(t(5), "runner-a", "db", 1, JobResult::Applied),
            Err(Refusal::WrongRunner)
        );
        assert_eq!(r.state(1), JobState::Claimed);
    }

    #[test]
    fn approve_past_the_window_expires_the_job_like_tick() {
        let mut r = Rig::new();
        let nonce = r.waiting(1, trust_kind(), trust_scope());
        r.jobs.take_events();
        assert_eq!(
            r.approve(t(2) + 7 * MIN, 1, &nonce, &trust_scope()),
            Err(Refusal::NoSuchRequest)
        );
        assert_eq!(r.state(1), JobState::Done(JobResult::TimedOut));
        assert_eq!(r.gate.busy(), None);
        assert_eq!(r.gate.strikes, 1);
        assert_eq!(r.gate.cooldown_until, Some(t(2) + 10 * MIN));
        assert_eq!(
            r.jobs.take_events(),
            vec![JobEvent::TimedOut {
                id: 1,
                project: "web".into(),
                at: t(2) + 5 * MIN,
            }]
        );
        r.tick(t(2) + 8 * MIN);
        assert!(r.jobs.take_events().is_empty(), "no second event");
        assert_eq!(r.gate.strikes, 1);
    }

    #[test]
    fn refuse_with_a_non_refusal_result_is_scope_mismatch() {
        let mut r = Rig::new();
        r.request(t(0), 1, trust_kind()).unwrap();
        r.jobs.poll(t(1), &mut r.gate, "runner-a").unwrap();
        assert_eq!(
            r.jobs
                .refuse(t(2), &mut r.gate, "runner-a", 1, JobResult::Applied),
            Err(Refusal::ScopeMismatch)
        );
    }

    #[test]
    fn clock_stepping_backward_does_not_revive_a_job() {
        let mut r = Rig::new();
        let nonce = r.waiting(1, trust_kind(), trust_scope());
        assert!(r.jobs.job(t(2) + 6 * MIN, 1).is_some());
        assert_eq!(
            r.approve(t(3), 1, &nonce, &trust_scope()),
            Err(Refusal::NoSuchRequest),
            "t(3) is clamped to the late high-water mark, past the window"
        );
    }

    #[test]
    fn done_apply_job_drops_manifest() {
        let mut r = Rig::new();
        let kind = JobKind::Apply {
            manifest: r#"{"k":"VALUE123"}"#.into(),
            allow_destroy: false,
        };
        r.request(t(0), 1, kind).unwrap();
        r.jobs.poll(t(1), &mut r.gate, "runner-a").unwrap();
        r.jobs
            .refuse(
                t(2),
                &mut r.gate,
                "runner-a",
                1,
                JobResult::PlanFailed(failure("tf_error")),
            )
            .unwrap();
        let job = r.jobs.job(t(3), 1).unwrap();
        assert!(matches!(job.state, JobState::Done(_)));
        assert!(
            matches!(&job.kind, JobKind::Apply { manifest, .. } if manifest.is_empty()),
            "{:?}",
            job.kind
        );
    }

    #[test]
    fn done_jobs_pruned_after_an_hour() {
        let mut r = Rig::new();
        r.request(t(0), 1, trust_kind()).unwrap();
        r.jobs.poll(t(1), &mut r.gate, "runner-a").unwrap();
        r.jobs
            .refuse(
                t(2),
                &mut r.gate,
                "runner-a",
                1,
                JobResult::PlanFailed(failure("tf_error")),
            )
            .unwrap();
        r.tick(t(2 + 3599));
        assert!(r.jobs.job(t(2 + 3599), 1).is_some());
        r.tick(t(2 + 3600));
        assert!(r.jobs.job(t(2 + 3600), 1).is_none());

        r.request(t(2 + 3601), 2, trust_kind()).unwrap();
        r.jobs.poll(t(2 + 3602), &mut r.gate, "runner-a").unwrap();
        let lapsed = 2 + 3601 + r.policy.plan_timeout.as_secs();
        r.tick(t(lapsed));
        assert!(matches!(
            r.jobs.job(t(lapsed), 2).unwrap().state,
            JobState::Done(_)
        ));
        r.tick(t(lapsed + 3600));
        assert!(
            r.jobs.job(t(lapsed + 3600), 2).is_none(),
            "a planning timeout is a Done job too"
        );
    }

    #[test]
    fn precheck_matches_request_and_changes_nothing() {
        let mut r = Rig::new();
        let p = r.policy.clone();
        assert_eq!(r.jobs.precheck(t(0), &r.gate, &p, "web"), Ok(()));
        assert_eq!(
            r.jobs.precheck(t(0), &r.gate, &p, "nope"),
            Err(Refusal::UnknownProject)
        );
        assert_eq!(r.gate.busy(), None);
        assert!(r.gate.accepted.is_empty());
        r.request(t(0), 1, trust_kind()).unwrap();
        assert_eq!(
            r.jobs.precheck(t(1), &r.gate, &p, "web"),
            Err(Refusal::Busy)
        );
        r.jobs.kill(t(2), &mut r.gate, &p, "web").unwrap();
        assert_eq!(r.jobs.precheck(t(3), &r.gate, &p, "web"), Ok(()));
        r.request(t(4), 2, trust_kind()).unwrap();
        r.jobs.poll(t(5), &mut r.gate, "runner-a").unwrap();
        let nonce = {
            r.submit(t(6), 2, trust_scope()).unwrap();
            r.nonce(2)
        };
        r.jobs
            .decline(t(7), &mut r.gate, &p, 2)
            .map(|()| nonce)
            .unwrap();
        assert!(matches!(
            r.jobs.precheck(t(8), &r.gate, &p, "web"),
            Err(Refusal::Cooldown { .. })
        ));
    }

    #[test]
    fn precheck_sees_the_rate_cap() {
        let mut r = Rig::new();
        let p = r.policy.clone();
        for i in 0..p.max_requests {
            let at = t(i as u64);
            r.request(at, i as u64 + 1, trust_kind()).unwrap();
            r.jobs.kill(at, &mut r.gate, &p, "web").unwrap();
            r.gate.cooldown_until = None;
        }
        let now = t(p.max_requests as u64);
        assert!(matches!(
            r.jobs.precheck(now, &r.gate, &p, "web"),
            Err(Refusal::RateCapped { .. })
        ));
        assert_eq!(r.jobs.precheck(t(3600 + 100), &r.gate, &p, "web"), Ok(()));
    }

    #[test]
    fn reopen_trusted_puts_a_finished_trust_back_to_claimed() {
        let mut r = Rig::new();
        let scope = trust_scope();
        let nonce = r.waiting(1, trust_kind(), scope.clone());
        r.approve(t(3), 1, &nonce, &scope).unwrap();
        r.jobs.claim(t(4), "runner-a", 1).unwrap();
        r.jobs
            .finish(t(5), "runner-a", "web", 1, JobResult::Trusted)
            .unwrap();
        assert!(r.jobs.reopen_trusted(1));
        assert_eq!(r.state(1), JobState::Claimed);
        assert!(!r.jobs.reopen_trusted(1));
    }

    #[test]
    fn recipe_request_is_filed_under_its_name_and_holds_the_slot() {
        let mut r = Rig::new();
        let job = r.request_recipe(t(0), 1, "scan").unwrap();
        assert_eq!(job.project, "scan");
        assert_eq!(job.state, JobState::Queued);
        assert_eq!(r.gate.busy(), Some(Occupant::Job(1)));
        assert_eq!(
            r.jobs.take_events(),
            vec![JobEvent::Requested {
                id: 1,
                project: "scan".into(),
                kind: "recipe",
                reason: "run the recipe".into(),
                at: t(0),
            }]
        );
    }

    #[test]
    fn unknown_recipe_is_refused() {
        let mut r = Rig::new();
        assert_eq!(
            r.request_recipe(t(0), 1, "nope"),
            Err(Refusal::UnknownRecipe)
        );
        assert_eq!(
            r.request_recipe(t(0), 1, "web"),
            Err(Refusal::UnknownRecipe),
            "a project name is not a recipe name"
        );
        assert_eq!(
            r.request(t(0), 1, trust_kind()).map(|j| j.id),
            Ok(1),
            "trust still finds its project"
        );
        let mut r = Rig::new();
        let res = r.jobs.request(
            t(0),
            &mut r.gate,
            &r.policy,
            &mut r.entropy,
            1,
            "scan",
            trust_kind(),
            "why",
        );
        assert_eq!(
            res,
            Err(Refusal::UnknownProject),
            "a recipe name is not a project name"
        );
        assert_eq!(r.gate.busy(), None);
        assert_eq!(
            r.jobs.precheck_recipe(t(0), &r.gate, &r.policy, "nope"),
            Err(Refusal::UnknownRecipe)
        );
    }

    #[test]
    fn recipe_walks_to_done_and_drops_its_parameters() {
        let mut r = Rig::new();
        r.approved_recipe(0, 1, "backup").unwrap();
        assert_eq!(r.gate.busy(), None, "approved recipes free the slot");
        let scope = r.jobs.claim(t(10), "runner-a", 1).unwrap();
        assert_eq!(scope, recipe_scope("backup"));
        r.jobs.take_events();
        r.jobs
            .finish(t(11), "runner-a", "backup", 1, JobResult::Ran)
            .unwrap();
        assert_eq!(r.state(1), JobState::Done(JobResult::Ran));
        assert_eq!(
            r.jobs.take_events(),
            vec![JobEvent::Ran {
                id: 1,
                project: "backup".into(),
                at: t(11),
            }]
        );
        assert_eq!(
            r.jobs.job(t(12), 1).unwrap().kind,
            JobKind::Recipe {
                params: String::new()
            },
            "the parameters text is dropped when the job is done"
        );
    }

    #[test]
    fn second_claim_of_an_approved_recipe_is_already_claimed() {
        let mut r = Rig::new();
        r.approved_recipe(0, 1, "backup").unwrap();
        r.jobs.claim(t(10), "runner-a", 1).unwrap();
        assert_eq!(
            r.jobs.claim(t(11), "runner-a", 1),
            Err(Refusal::AlreadyClaimed)
        );
        assert_eq!(r.state(1), JobState::Claimed);
    }

    #[test]
    fn wrong_runner_is_refused_for_a_recipe_job() {
        let mut r = Rig::new();
        r.request_recipe(t(0), 1, "backup").unwrap();
        assert!(r.jobs.poll(t(1), &mut r.gate, "runner-b").is_none());
        r.jobs.poll(t(1), &mut r.gate, "runner-a").unwrap();
        assert_eq!(
            r.jobs.submit(
                t(2),
                &mut r.gate,
                "runner-b",
                1,
                recipe_scope("backup"),
                &mut r.entropy
            ),
            Err(Refusal::WrongRunner)
        );
        r.submit(t(2), 1, recipe_scope("backup")).unwrap();
        let nonce = r.nonce(1);
        r.approve(t(3), 1, &nonce, &recipe_scope("backup")).unwrap();
        assert!(r.jobs.poll(t(4), &mut r.gate, "runner-b").is_none());
        assert_eq!(
            r.jobs.poll(t(4), &mut r.gate, "runner-a").map(|j| j.id),
            Some(1)
        );
        assert_eq!(r.jobs.claim(t(5), "runner-b", 1), Err(Refusal::WrongRunner));
        r.jobs.claim(t(5), "runner-a", 1).unwrap();
        assert_eq!(
            r.jobs.finish(t(6), "runner-b", "backup", 1, JobResult::Ran),
            Err(Refusal::WrongRunner)
        );
        assert_eq!(
            r.jobs.finish(t(6), "runner-a", "web", 1, JobResult::Ran),
            Err(Refusal::WrongRunner),
            "the name must be the job's"
        );
        assert_eq!(r.state(1), JobState::Claimed);
    }

    #[test]
    fn recipe_scope_for_another_recipe_or_kind_is_refused_at_submit() {
        let mut r = Rig::new();
        r.request_recipe(t(0), 1, "backup").unwrap();
        r.jobs.poll(t(1), &mut r.gate, "runner-a").unwrap();
        assert_eq!(
            r.submit(t(2), 1, recipe_scope("scan")),
            Err(Refusal::ScopeMismatch)
        );
        assert_eq!(
            r.submit(t(2), 1, trust_scope()),
            Err(Refusal::ScopeMismatch)
        );
        let JobScope::Recipe(mut bad) = recipe_scope("backup") else {
            unreachable!()
        };
        bad.args = "x".into();
        assert_eq!(
            r.submit(t(2), 1, JobScope::Recipe(bad)),
            Err(Refusal::MalformedScope)
        );
        let mut r = Rig::new();
        r.request(t(0), 1, trust_kind()).unwrap();
        r.jobs.poll(t(1), &mut r.gate, "runner-a").unwrap();
        assert_eq!(
            r.submit(t(2), 1, recipe_scope("web")),
            Err(Refusal::ScopeMismatch),
            "a recipe scope for a trust job"
        );
    }

    #[test]
    fn recipe_results_are_refused_for_other_kinds_and_the_reverse() {
        let failure = || Failure {
            category: "exit".into(),
            addresses: Vec::new(),
            detail: None,
            errors: Vec::new(),
        };
        let mut r = Rig::new();
        r.approved_recipe(0, 1, "backup").unwrap();
        r.jobs.claim(t(10), "runner-a", 1).unwrap();
        for bad in [
            JobResult::Trusted,
            JobResult::Applied,
            JobResult::ApplyFailed(failure()),
            JobResult::Refused(failure()),
            JobResult::PlanFailed(failure()),
            JobResult::Declined,
            JobResult::TimedOut,
            JobResult::Killed,
        ] {
            assert_eq!(
                r.jobs.finish(t(11), "runner-a", "backup", 1, bad.clone()),
                Err(Refusal::ScopeMismatch),
                "{bad:?}"
            );
        }
        assert_eq!(r.state(1), JobState::Claimed);
        r.jobs
            .finish(
                t(12),
                "runner-a",
                "backup",
                1,
                JobResult::RecipeFailed(failure()),
            )
            .unwrap();
        assert_eq!(
            r.jobs.take_events().last(),
            Some(&JobEvent::RecipeFailed {
                id: 1,
                project: "backup".into(),
                at: t(12),
            })
        );

        for (kind, scope) in [(trust_kind(), trust_scope()), (apply_kind(), apply_scope())] {
            let mut r = Rig::new();
            let nonce = r.waiting(1, kind, scope.clone());
            r.approve(t(3), 1, &nonce, &scope).unwrap();
            r.jobs.claim(t(4), "runner-a", 1).unwrap();
            for bad in [JobResult::Ran, JobResult::RecipeFailed(failure())] {
                assert_eq!(
                    r.jobs.finish(t(5), "runner-a", "web", 1, bad.clone()),
                    Err(Refusal::ScopeMismatch),
                    "{bad:?}"
                );
            }
            assert_eq!(r.state(1), JobState::Claimed);
        }
    }

    #[test]
    fn recipe_may_end_outcome_unknown_and_refuse_during_planning() {
        let mut r = Rig::new();
        r.approved_recipe(0, 1, "backup").unwrap();
        r.jobs.claim(t(10), "runner-a", 1).unwrap();
        r.jobs
            .finish(t(11), "runner-a", "backup", 1, JobResult::OutcomeUnknown)
            .unwrap();
        assert_eq!(r.state(1), JobState::Done(JobResult::OutcomeUnknown));

        let mut r = Rig::new();
        r.request_recipe(t(0), 1, "scan").unwrap();
        r.jobs.poll(t(1), &mut r.gate, "runner-a").unwrap();
        let failure = Failure {
            category: "bad_params".into(),
            addresses: Vec::new(),
            detail: None,
            errors: Vec::new(),
        };
        r.jobs
            .refuse(
                t(2),
                &mut r.gate,
                "runner-a",
                1,
                JobResult::Refused(failure),
            )
            .unwrap();
        assert_eq!(r.gate.busy(), None);
        assert_eq!(
            r.jobs.job(t(3), 1).unwrap().kind,
            JobKind::Recipe {
                params: String::new()
            }
        );
    }

    #[test]
    fn a_result_for_a_forgotten_recipe_job_is_accepted_only_as_outcome_unknown() {
        let mut r = Rig::new();
        assert_eq!(
            r.jobs.finish(t(1), "runner-a", "backup", 9, JobResult::Ran),
            Err(Refusal::NoSuchRequest)
        );
        assert_eq!(
            r.jobs
                .finish(t(1), "runner-b", "backup", 9, JobResult::OutcomeUnknown),
            Err(Refusal::WrongRunner)
        );
        r.jobs
            .finish(t(1), "runner-a", "backup", 9, JobResult::OutcomeUnknown)
            .unwrap();
        assert_eq!(
            r.jobs.take_events(),
            vec![JobEvent::OutcomeUnknown {
                id: 9,
                project: "backup".into(),
                at: t(1),
            }]
        );
    }

    #[test]
    fn recipe_request_is_busy_while_an_ssh_request_awaits_a_verdict() {
        let mut r = Rig::new();
        r.gate
            .admit(t(0), &r.policy, Occupant::Ssh(99))
            .expect("the slot is free");
        assert_eq!(r.request_recipe(t(1), 1, "scan"), Err(Refusal::Busy));
        assert_eq!(
            r.jobs.precheck_recipe(t(1), &r.gate, &r.policy, "scan"),
            Err(Refusal::Busy)
        );
        assert!(r.jobs.take_events().is_empty());
        r.gate.release(Occupant::Ssh(99));
        assert!(r.request_recipe(t(2), 1, "scan").is_ok());
    }

    #[test]
    fn recipe_request_is_busy_while_another_job_awaits_a_verdict() {
        for step in 0..3 {
            let mut r = Rig::new();
            r.request(t(0), 1, trust_kind()).unwrap();
            if step >= 1 {
                r.jobs.poll(t(1), &mut r.gate, "runner-a").unwrap();
            }
            if step >= 2 {
                r.submit(t(2), 1, trust_scope()).unwrap();
            }
            assert_eq!(
                r.request_recipe(t(3), 2, "scan"),
                Err(Refusal::Busy),
                "trust at step {step}"
            );
        }
        let mut r = Rig::new();
        r.request_recipe(t(0), 1, "scan").unwrap();
        assert_eq!(r.request_recipe(t(1), 2, "scan"), Err(Refusal::Busy));
        assert_eq!(r.request_recipe(t(1), 2, "backup"), Err(Refusal::Busy));
        assert_eq!(r.request(t(1), 2, trust_kind()), Err(Refusal::Busy));
        let mut r = Rig::new();
        r.waiting(1, trust_kind(), trust_scope());
        assert_eq!(
            r.jobs.waiting(t(3)).map(|j| j.id),
            Some(1),
            "a waiting job is the one awaiting the verdict"
        );
        assert_eq!(r.request_recipe(t(3), 2, "scan"), Err(Refusal::Busy));
    }

    #[test]
    fn recipe_request_is_admitted_while_another_recipe_is_approved_or_claimed() {
        let mut r = Rig::new();
        r.approved_recipe(0, 1, "backup").unwrap();
        assert!(r.request_recipe(t(10), 2, "scan").is_ok(), "one approved");
        let mut r = Rig::new();
        r.approved_recipe(0, 1, "backup").unwrap();
        r.jobs.claim(t(10), "runner-a", 1).unwrap();
        assert!(r.request_recipe(t(11), 2, "scan").is_ok(), "one claimed");
        assert_eq!(r.gate.busy(), Some(Occupant::Job(2)));
    }

    #[test]
    fn the_fifth_concurrent_recipe_is_refused() {
        let mut r = Rig::new();
        assert_eq!(r.policy.max_running_recipes, 4);
        for i in 0..3u64 {
            r.running_recipe(i * 10, i + 1, "scan");
        }
        r.approved_recipe(30, 4, "scan").unwrap();
        assert!(matches!(r.state(4), JobState::Approved { .. }));
        assert_eq!(
            r.request_recipe(t(50), 5, "scan"),
            Err(Refusal::Busy),
            "three claimed and one approved make four"
        );
        assert_eq!(
            r.jobs.precheck_recipe(t(50), &r.gate, &r.policy, "scan"),
            Err(Refusal::Busy)
        );
        assert_eq!(r.gate.busy(), None, "the refusal took no slot");
        r.jobs
            .finish(t(51), "runner-a", "scan", 1, JobResult::Ran)
            .unwrap();
        assert!(r.request_recipe(t(52), 5, "scan").is_ok(), "a place opened");
    }

    #[test]
    fn the_running_limit_follows_the_policy() {
        let mut r = Rig::new();
        r.policy.max_running_recipes = 1;
        r.approved_recipe(0, 1, "scan").unwrap();
        assert_eq!(r.request_recipe(t(10), 2, "scan"), Err(Refusal::Busy));
        assert_eq!(r.request_recipe(t(10), 2, "backup"), Err(Refusal::Busy));
    }

    #[test]
    fn second_run_of_a_non_parallel_recipe_is_refused_and_a_parallel_one_admitted() {
        let mut r = Rig::new();
        r.approved_recipe(0, 1, "backup").unwrap();
        assert_eq!(r.request_recipe(t(10), 2, "backup"), Err(Refusal::Busy));
        r.jobs.claim(t(11), "runner-a", 1).unwrap();
        assert_eq!(
            r.request_recipe(t(12), 2, "backup"),
            Err(Refusal::Busy),
            "still refused while claimed"
        );
        assert!(
            r.request_recipe(t(13), 2, "scan").is_ok(),
            "another recipe is not blocked"
        );

        let mut r = Rig::new();
        r.running_recipe(0, 1, "scan");
        r.approved_recipe(10, 2, "scan").unwrap();
        assert!(matches!(r.state(1), JobState::Claimed));
        assert!(matches!(r.state(2), JobState::Approved { .. }));
        assert!(
            r.request_recipe(t(21), 3, "scan").is_ok(),
            "a parallel recipe runs beside a claimed and an approved run"
        );
    }

    #[test]
    fn a_non_parallel_recipe_may_run_again_once_the_first_is_over() {
        let mut r = Rig::new();
        r.approved_recipe(0, 1, "backup").unwrap();
        r.jobs.claim(t(10), "runner-a", 1).unwrap();
        r.jobs
            .finish(t(11), "runner-a", "backup", 1, JobResult::Ran)
            .unwrap();
        assert!(r.request_recipe(t(12), 2, "backup").is_ok());
    }

    #[test]
    fn trust_is_admitted_while_a_recipe_runs_and_refused_while_an_apply_is_unfinished() {
        let mut r = Rig::new();
        r.approved_recipe(0, 1, "backup").unwrap();
        r.jobs.claim(t(10), "runner-a", 1).unwrap();
        r.approved_recipe(20, 2, "scan").unwrap();
        assert!(r.request(t(30), 3, trust_kind()).is_ok(), "recipes run");
        assert_eq!(
            r.jobs.precheck(t(31), &r.gate, &r.policy, "web"),
            Err(Refusal::Busy),
            "the trust now waits for a verdict"
        );

        for stage in 0..3 {
            let mut r = Rig::new();
            let scope = apply_scope();
            let nonce = r.waiting(1, apply_kind(), scope.clone());
            if stage >= 1 {
                r.approve(t(3), 1, &nonce, &scope).unwrap();
            }
            if stage >= 2 {
                r.jobs.claim(t(4), "runner-a", 1).unwrap();
            }
            assert_eq!(
                r.request(t(5), 2, trust_kind()),
                Err(Refusal::Busy),
                "apply at stage {stage}"
            );
            assert_eq!(
                r.jobs.precheck(t(5), &r.gate, &r.policy, "web"),
                Err(Refusal::Busy),
                "precheck agrees at stage {stage}"
            );
        }
    }

    #[test]
    fn apply_is_refused_while_a_trust_runs_and_admitted_while_a_recipe_runs() {
        let mut r = Rig::new();
        let nonce = r.waiting(1, trust_kind(), trust_scope());
        r.approve(t(3), 1, &nonce, &trust_scope()).unwrap();
        assert_eq!(r.request(t(4), 2, apply_kind()), Err(Refusal::Busy));
        assert_eq!(
            r.request_recipe(t(4), 2, "scan").map(|j| j.id),
            Ok(2),
            "a running trust does not block a recipe"
        );
        let mut r = Rig::new();
        r.approved_recipe(0, 1, "scan").unwrap();
        assert!(r.request(t(10), 2, apply_kind()).is_ok());
    }

    #[test]
    fn kill_by_project_leaves_recipe_jobs_alone() {
        let mut r = Rig::new();
        r.running_recipe(0, 2, "backup");
        r.approved_recipe(10, 1, "scan").unwrap();
        r.request_recipe(t(21), 3, "scan").unwrap();
        r.jobs.take_events();
        let p = r.policy.clone();
        r.jobs.kill(t(22), &mut r.gate, &p, "web").unwrap();
        assert!(matches!(r.state(1), JobState::Approved { .. }));
        assert_eq!(r.state(2), JobState::Claimed);
        assert_eq!(r.state(3), JobState::Queued);
        assert_eq!(r.gate.busy(), Some(Occupant::Job(3)));
        assert!(r.jobs.take_events().is_empty());
        assert_eq!(
            r.jobs.kill(t(23), &mut r.gate, &p, "scan"),
            Err(Refusal::UnknownProject),
            "a recipe name is not a project"
        );
    }

    #[test]
    fn kill_by_project_still_ends_a_terraform_job_beside_running_recipes() {
        let mut r = Rig::new();
        r.approved_recipe(0, 1, "scan").unwrap();
        r.request(t(10), 2, trust_kind()).unwrap();
        let p = r.policy.clone();
        r.jobs.kill(t(11), &mut r.gate, &p, "web").unwrap();
        assert_eq!(r.state(2), JobState::Done(JobResult::Killed));
        assert!(matches!(r.state(1), JobState::Approved { .. }));
        assert_eq!(r.gate.busy(), None);
    }

    #[test]
    fn poll_hands_out_an_approval_before_a_queued_job_and_the_queued_job_after_the_claim() {
        let mut r = Rig::new();
        r.approved_recipe(0, 1, "scan").unwrap();
        r.request(t(10), 2, trust_kind()).unwrap();
        assert_eq!(
            r.jobs.poll(t(11), &mut r.gate, "runner-a").map(|j| j.id),
            Some(1),
            "the approval is handed out first"
        );
        r.jobs.claim(t(12), "runner-a", 1).unwrap();
        let polled = r.jobs.poll(t(13), &mut r.gate, "runner-a").unwrap();
        assert_eq!(polled.id, 2, "the queued job is not starved");
        assert!(matches!(polled.state, JobState::Working { .. }));
        r.submit(t(14), 2, trust_scope()).unwrap();
        assert!(
            r.jobs.poll(t(15), &mut r.gate, "runner-a").is_none(),
            "nothing else to hand out"
        );
    }

    /// The answer to a poll, or the submit after it, can be lost on the way.
    /// A runner polls only when it is not planning, so a poll while its job is
    /// `Working` says that it does not have the job.
    #[test]
    fn a_job_whose_runner_polls_again_before_it_submits_is_handed_out_again() {
        let mut r = Rig::new();
        r.request(t(0), 1, trust_kind()).unwrap();
        let first = r.jobs.poll(t(1), &mut r.gate, "runner-a").unwrap();
        r.jobs.take_events();
        assert!(r.jobs.poll(t(2), &mut r.gate, "runner-b").is_none());
        let again = r.jobs.poll(t(3), &mut r.gate, "runner-a").unwrap();
        assert_eq!((again.id, &again.state), (1, &first.state));
        assert_eq!(r.jobs.take_events(), vec![], "it started once");
        r.submit(t(4), 1, trust_scope()).unwrap();
        assert!(
            r.jobs.poll(t(5), &mut r.gate, "runner-a").is_none(),
            "not once the approver is asked"
        );
    }

    #[test]
    fn handing_a_job_out_again_does_not_extend_its_time_limit() {
        let mut r = Rig::new();
        r.request(t(0), 1, trust_kind()).unwrap();
        for at in [1, 5 * 60, 10 * 60 - 1] {
            assert!(r.jobs.poll(t(at), &mut r.gate, "runner-a").is_some());
        }
        assert!(r.jobs.poll(t(10 * 60), &mut r.gate, "runner-a").is_none());
        assert_eq!(
            r.state(1),
            JobState::Done(JobResult::PlanFailed(failure("plan_timeout")))
        );
        assert_eq!(r.gate.busy(), None);
    }

    #[test]
    fn a_recipe_filed_behind_an_approved_recipe_stays_queued_until_the_first_is_claimed() {
        let mut r = Rig::new();
        r.approved_recipe(0, 1, "scan").unwrap();
        r.request_recipe(t(10), 2, "scan").unwrap();
        for at in [11, 12, 13] {
            assert_eq!(
                r.jobs.poll(t(at), &mut r.gate, "runner-a").map(|j| j.id),
                Some(1),
                "the approval comes back on every poll"
            );
            assert_eq!(r.state(2), JobState::Queued);
        }
        r.jobs.claim(t(14), "runner-a", 1).unwrap();
        let next = r.jobs.poll(t(15), &mut r.gate, "runner-a").unwrap();
        assert_eq!(next.id, 2);
        assert!(matches!(next.state, JobState::Working { .. }));
    }

    /// A runner waiting on an approval treats any other poll answer as the
    /// end of that job and throws its saved plan away. A recipe may now be
    /// queued while an apply is approved, so the apply must keep coming back
    /// until it is claimed, and the recipe must stay queued meanwhile.
    #[test]
    fn a_recipe_queued_behind_an_approved_apply_is_not_shown_ahead_of_it() {
        let mut r = Rig::new();
        r.request(t(0), 1, apply_kind()).unwrap();
        r.jobs.poll(t(1), &mut r.gate, "runner-a").unwrap();
        let scope = apply_scope();
        r.submit(t(2), 1, scope.clone()).unwrap();
        let nonce = r.nonce(1);
        r.approve(t(3), 1, &nonce, &scope).unwrap();
        r.request_recipe(t(4), 2, "scan").unwrap();

        for at in [5, 6] {
            assert_eq!(
                r.jobs.poll(t(at), &mut r.gate, "runner-a").map(|j| j.id),
                Some(1),
                "the approved apply, on every poll until claimed"
            );
        }
        assert_eq!(r.state(2), JobState::Queued, "the recipe has not started");
        r.jobs.claim(t(7), "runner-a", 1).unwrap();
        assert_eq!(
            r.jobs.poll(t(8), &mut r.gate, "runner-a").map(|j| j.id),
            Some(2)
        );
    }

    #[test]
    fn an_approved_recipe_lapses_on_its_own_clock_beside_a_claimed_one() {
        let mut r = Rig::new();
        r.running_recipe(0, 1, "scan");
        r.approved_recipe(600, 2, "scan").unwrap();
        let lapse = 602 + r.policy.max_plan_age.as_secs();
        r.tick(t(lapse - 1));
        assert!(matches!(r.state(2), JobState::Approved { .. }), "not yet");
        r.tick(t(lapse + 1));
        assert_eq!(r.state(2), JobState::Done(JobResult::TimedOut));
        assert_eq!(
            r.state(1),
            JobState::Claimed,
            "the running one is unaffected"
        );
        assert_eq!(
            r.jobs.claim(t(lapse + 2), "runner-a", 2),
            Err(Refusal::NoSuchRequest)
        );
    }

    #[test]
    fn a_claimed_recipe_lapses_to_outcome_unknown_on_its_own_clock_beside_a_later_one() {
        let mut r = Rig::new();
        r.running_recipe(0, 1, "scan");
        r.running_recipe(600, 2, "scan");
        let ttl = r.policy.claim_ttl.as_secs();
        r.tick(t(4 + ttl + 1));
        assert_eq!(r.state(1), JobState::Done(JobResult::OutcomeUnknown));
        assert_eq!(r.state(2), JobState::Claimed);
        assert_eq!(
            r.jobs.active(t(4 + ttl + 2)).map(|j| j.id),
            Some(2),
            "the one still running is the active one"
        );
        r.tick(t(604 + ttl + 1));
        assert_eq!(r.state(2), JobState::Done(JobResult::OutcomeUnknown));
    }

    #[test]
    fn active_prefers_the_job_holding_the_slot_over_running_recipes() {
        let mut r = Rig::new();
        assert!(r.jobs.active(t(0)).is_none());
        r.running_recipe(0, 1, "scan");
        r.approved_recipe(10, 2, "scan").unwrap();
        assert_eq!(r.jobs.active(t(20)).map(|j| j.id), Some(1));
        r.request(t(21), 3, trust_kind()).unwrap();
        assert_eq!(r.jobs.active(t(22)).map(|j| j.id), Some(3));
        assert!(r.jobs.waiting(t(22)).is_none());
    }

    #[test]
    fn finished_recipes_are_pruned_after_the_retention_and_running_ones_are_not() {
        let mut r = Rig::new();
        r.policy.max_plan_age = Duration::from_secs(10 * 3600);
        r.running_recipe(0, 1, "scan");
        r.approved_recipe(10, 2, "scan").unwrap();
        r.jobs
            .finish(t(21), "runner-a", "scan", 1, JobResult::Ran)
            .unwrap();
        r.tick(t(22));
        assert!(r.jobs.job(t(22), 1).is_some());
        r.tick(t(21 + 3601));
        assert!(r.jobs.job(t(21 + 3602), 1).is_none(), "finished and old");
        assert!(
            matches!(r.state(2), JobState::Approved { .. }),
            "still approved"
        );
    }

    #[test]
    fn a_running_recipe_holds_no_slot_so_a_restarted_daemon_has_nothing_to_free() {
        let mut r = Rig::new();
        r.approved_recipe(0, 1, "backup").unwrap();
        r.jobs.claim(t(10), "runner-a", 1).unwrap();
        assert_eq!(r.gate.busy(), None);
        let saved = r.gate.clone();
        let mut restarted = Rig::new();
        restarted.gate = saved;
        assert_eq!(restarted.gate.busy(), None);
        assert!(restarted.request_recipe(t(20), 2, "backup").is_ok());
        assert_eq!(
            restarted
                .jobs
                .finish(t(21), "runner-a", "backup", 1, JobResult::OutcomeUnknown),
            Ok(()),
            "the runner's re-sent result for the forgotten job is recorded"
        );
    }

    /// A job `web` of `kind` brought to `state`, the ledger lines that go
    /// with it, and the fresh instance's verdict on restoring it.
    mod restore {
        use super::*;

        fn facts(entries: &[JobEvent]) -> LedgerFacts {
            let mut facts = LedgerFacts::default();
            for event in entries {
                facts.record(&crate::store::LedgerEntry::from(event));
            }
            facts
        }

        /// The job, brought to the named state by the ordinary calls, with
        /// the events those calls produced.
        fn at(state: &str, id: u64, rig: &mut Rig) -> Vec<JobEvent> {
            rig.request(t(0), id, trust_kind()).unwrap();
            if state != "queued" {
                rig.jobs.poll(t(1), &mut rig.gate, "runner-a").unwrap();
            }
            if matches!(state, "waiting" | "approved" | "claimed" | "done") {
                rig.submit(t(2), id, trust_scope()).unwrap();
            }
            if matches!(state, "approved" | "claimed" | "done") {
                let JobState::Waiting { nonce, scope, .. } =
                    rig.jobs.job(t(2), id).unwrap().state.clone()
                else {
                    panic!("not waiting");
                };
                rig.jobs
                    .approve(t(3), &mut rig.gate, &rig.policy, id, &nonce, &scope)
                    .unwrap();
            }
            if matches!(state, "claimed" | "done") {
                rig.jobs.claim(t(4), "runner-a", id).unwrap();
            }
            if state == "done" {
                rig.jobs
                    .finish(t(5), "runner-a", "web", id, JobResult::Trusted)
                    .unwrap();
            }
            rig.jobs.take_events()
        }

        fn restored(rig: &Rig, facts: &LedgerFacts) -> (Jobs, Vec<Dropped>) {
            let text = serde_json::to_string(&rig.jobs.snapshot()).unwrap();
            let mut after = jobs();
            let dropped = after.restore(serde_json::from_str(&text).unwrap(), facts);
            (after, dropped)
        }

        /// Kept as it was with the events its life produced; dropped with no
        /// ledger at all, and with each contradiction.
        fn row(state: &str, contradictions: &[JobEvent], needs_approval: Option<bool>) {
            let mut rig = Rig::new();
            let events = at(state, 7, &mut rig);
            let (mut after, dropped) = restored(&rig, &facts(&events));
            assert_eq!(dropped, [], "{state}");
            assert_eq!(after.job(t(6), 7), rig.jobs.job(t(6), 7), "{state}");

            let unrequested: Vec<JobEvent> = events
                .iter()
                .filter(|e| !matches!(e, JobEvent::Requested { .. }))
                .cloned()
                .collect();
            let mut wrong = vec![unrequested];
            if needs_approval == Some(true) {
                wrong.push(
                    events
                        .iter()
                        .filter(|e| !matches!(e, JobEvent::Approved { .. }))
                        .cloned()
                        .collect(),
                );
            }
            for extra in contradictions {
                let mut all = events.clone();
                all.push(extra.clone());
                wrong.push(all);
            }
            for events in wrong {
                let (mut after, dropped) = restored(&rig, &facts(&events));
                assert_eq!(dropped.len(), 1, "{state}: {events:?}");
                assert_eq!(dropped[0].id, Some(7));
                assert!(after.job(t(6), 7).is_none(), "{state}");
            }
        }

        fn approved() -> JobEvent {
            JobEvent::Approved {
                id: 7,
                project: "web".into(),
                at: t(3),
            }
        }

        fn ended() -> [JobEvent; 3] {
            let (id, at) = (7, t(5));
            let project = || "web".to_owned();
            [
                JobEvent::Declined {
                    id,
                    project: project(),
                    at,
                },
                JobEvent::Killed {
                    id,
                    project: project(),
                    at,
                },
                JobEvent::OutcomeUnknown {
                    id,
                    project: project(),
                    at,
                },
            ]
        }

        fn verdict_or_end() -> Vec<JobEvent> {
            let mut all = vec![approved()];
            all.extend(ended());
            all
        }

        #[test]
        fn queued() {
            row("queued", &verdict_or_end(), None);
        }

        #[test]
        fn working() {
            row("working", &verdict_or_end(), None);
        }

        #[test]
        fn waiting() {
            row("waiting", &verdict_or_end(), None);
        }

        #[test]
        fn approved_job() {
            row("approved", &ended(), Some(true));
        }

        #[test]
        fn claimed() {
            row("claimed", &ended(), Some(true));
        }

        #[test]
        fn a_claim_is_taken_back_once() {
            let mut rig = Rig::new();
            at("approved", 7, &mut rig);
            let before = rig.jobs.snapshot().jobs;
            rig.jobs.claim(t(4), "runner-a", 7).unwrap();
            assert!(rig.jobs.unclaim(7));
            assert_eq!(rig.jobs.snapshot().jobs, before);
            assert!(!rig.jobs.unclaim(7), "nothing left to take back");
            rig.jobs.claim(t(5), "runner-a", 7).unwrap();
        }

        #[test]
        fn done_needs_nothing() {
            let mut rig = Rig::new();
            at("done", 7, &mut rig);
            let (mut after, dropped) = restored(&rig, &LedgerFacts::default());
            assert_eq!(dropped, []);
            assert_eq!(after.job(t(6), 7), rig.jobs.job(t(6), 7));
        }

        #[test]
        fn a_line_for_another_project_or_kind_does_not_back_a_job() {
            let mut rig = Rig::new();
            let events = at("waiting", 7, &mut rig);
            for change in [("db", "trust"), ("web", "apply")] {
                let mut facts = facts(&events);
                facts
                    .job_requested
                    .insert(7, (change.1.to_owned(), change.0.to_owned()));
                assert_eq!(restored(&rig, &facts).1.len(), 1, "{change:?}");
            }
        }

        #[test]
        fn one_of_two_jobs_is_dropped_and_the_other_kept() {
            let mut rig = Rig::new();
            let mut events = at("claimed", 7, &mut rig);
            rig.jobs
                .request(
                    t(10),
                    &mut rig.gate,
                    &rig.policy,
                    &mut rig.entropy,
                    8,
                    "backup",
                    recipe_kind(),
                    "back it up",
                )
                .unwrap();
            events.extend(rig.jobs.take_events());
            let mut both = facts(&events);
            both.job_approved.remove(&7);
            let (mut after, dropped) = restored(&rig, &both);
            assert_eq!(dropped.len(), 1, "{dropped:?}");
            assert_eq!(dropped[0].id, Some(7));
            assert!(after.job(t(11), 8).is_some());
        }

        #[test]
        fn a_saved_job_that_cannot_be_read_is_dropped_alone() {
            let mut rig = Rig::new();
            let events = at("claimed", 7, &mut rig);
            let mut snapshot = rig.jobs.snapshot();
            let mut unknown = snapshot.jobs[0].clone();
            unknown["entry"]["job"]["id"] = 9.into();
            unknown["entry"]["job"]["state"] = "Paused".into();
            snapshot.jobs.push(unknown);
            let mut after = jobs();
            let dropped = after.restore(snapshot, &facts(&events));
            assert_eq!(dropped.len(), 1, "{dropped:?}");
            assert_eq!(dropped[0].id, Some(9));
            assert!(after.job(t(6), 7).is_some());
        }
    }
}
