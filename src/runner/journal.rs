// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The crash journal for a claimed job. The loop writes `claim` before it
//! asks the daemon for the approval, the executor writes `begin` before
//! Terraform starts and `end` after it returns, and the loop writes
//! `report` with the result before it sends `finish`, then `close` once the
//! daemon has it. Whatever a restart finds short of `done` is acted on at
//! startup: a claim or an apply with no result is reported as an unknown
//! outcome (a trust as `runner_restarted`), and a result not yet delivered
//! is sent again.
//!
//! A recipe job has a journal of its own, in the job's directory
//! `state_dir/recipes/<name>/jobs/<job>/`, with the same phases: `claim`
//! before the claim is sent, `begin_recipe` before the command starts,
//! `report_run` with the result and its run report. A recipe claimed and
//! never started is reported as a failed run that ran nothing; one started
//! and never finished as an unknown outcome. Several recipes run at once,
//! two runs of one recipe among them, so the record is keyed by job: one
//! file holds one job, as a project's does, and no two jobs share a file.
//! The directory is removed when the job is over ([`forget_recipe_job`]),
//! so what is under `jobs/` is what is still open.
//!
//! A recipe job also has a [`NonceRecord`], `nonce.json` beside its
//! journal: the runner nonce of the scope submitted for it, written before
//! the submit and marked used before the command runs, so one approval
//! starts one command.
//!
//! A runner from before several recipes ran at once kept one journal and
//! one nonce record per recipe, in `state_dir/recipes/<name>/` itself. That
//! journal is still read at startup, so a claim such a runner left open is
//! reported; nothing new is written there.
//!
//! Who writes a file: each file has one writer at a time. The polling
//! thread writes a job's `claim` before a worker thread exists for it; the
//! worker writes that job's nonce mark and `begin_recipe`; the polling
//! thread writes the result after the worker has ended.

use std::fs::DirBuilder;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;

use crate::api::RunView;
use crate::job::Failure;
use crate::runner::state::{self, JournalFailure, Phase, ProjectPaths, write_atomic};

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_string())
}

/// The jobs that have a directory under a recipe's `jobs/`, in order.
/// `recipe` is what [`ProjectPaths::for_recipe`] returned. Empty when the
/// directory does not exist. An entry that is not a directory named by a
/// job id is passed over and returned in the second list, by name, for the
/// caller to report: it must not stop a runner that also serves Terraform.
pub fn recipe_job_ids(recipe: &ProjectPaths) -> io::Result<(Vec<u64>, Vec<String>)> {
    let entries = match std::fs::read_dir(recipe.recipe_jobs_dir()) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((Vec::new(), Vec::new())),
        Err(e) => return Err(e),
    };
    let (mut ids, mut stray) = (Vec::new(), Vec::new());
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        // Exactly the name `for_recipe_job` gives a job: no sign, no
        // leading zero.
        let id = name
            .to_str()
            .and_then(|n| n.parse::<u64>().ok().filter(|id| id.to_string() == n))
            .filter(|_| entry.file_type().is_ok_and(|t| t.is_dir()));
        match id {
            Some(id) => ids.push(id),
            None => stray.push(name.to_string_lossy().into_owned()),
        }
    }
    ids.sort_unstable();
    stray.sort();
    Ok((ids, stray))
}

/// Removes a recipe job's directory, journal and nonce record together:
/// the job is over, or never came to a claim. `job` is what
/// [`ProjectPaths::for_recipe_job`] returned. Nothing to remove is not an
/// error. With the record gone its nonce can never be spent, so an approval
/// handed over again for the job runs nothing.
pub fn forget_recipe_job(job: &ProjectPaths) -> io::Result<()> {
    match std::fs::remove_dir_all(job.dir()) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// What the journal says is still open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unfinished {
    /// Claimed (or being claimed), nothing done yet. `kind` is `trust`,
    /// `apply` or `recipe`.
    Claimed { job: u64, kind: String },
    /// Terraform apply, or a recipe's command, started and never returned.
    Applying { job: u64 },
    /// The result is known and the daemon may not have it.
    Reporting {
        job: u64,
        result: String,
        failure: Option<Failure>,
    },
}

/// One `journal.json`: a project's, or one recipe job's.
#[derive(Debug, Clone)]
pub struct Journal {
    path: PathBuf,
}

impl Journal {
    pub fn new(paths: &ProjectPaths) -> Journal {
        Journal {
            path: paths.journal_json(),
        }
    }

    fn read(&self) -> io::Result<Option<state::Journal>> {
        let bytes = match std::fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| invalid("journal.json is unreadable"))
    }

    /// The open entry, if any. An unreadable journal is an error, never a
    /// clean start: it may be hiding an unknown outcome.
    pub fn unfinished(&self) -> io::Result<Option<Unfinished>> {
        let Some(entry) = self.read()? else {
            return Ok(None);
        };
        let job = || -> io::Result<u64> {
            entry
                .job
                .parse()
                .map_err(|_| invalid("journal.json has a malformed job id"))
        };
        Ok(match entry.phase {
            Phase::Done => None,
            Phase::Applying => Some(Unfinished::Applying { job: job()? }),
            Phase::Claimed => Some(Unfinished::Claimed {
                job: job()?,
                kind: entry.kind.clone().unwrap_or_else(|| "apply".into()),
            }),
            Phase::Reporting => Some(Unfinished::Reporting {
                job: job()?,
                result: entry
                    .result
                    .clone()
                    .ok_or_else(|| invalid("journal.json has no result to report"))?,
                failure: entry.failure.clone().map(|f| Failure {
                    category: f.category,
                    addresses: f.addresses,
                    detail: f.detail,
                    errors: f.errors,
                }),
            }),
        })
    }

    /// The job journaled `applying` with no `end`, if any.
    pub fn pending_unknown(&self) -> io::Result<Option<u64>> {
        Ok(match self.unfinished()? {
            Some(Unfinished::Applying { job }) => Some(job),
            _ => None,
        })
    }

    /// Refuses when another job's entry is still open, so one job's record
    /// can never hide another's.
    fn only(&self, job: u64) -> io::Result<()> {
        let other = match self.unfinished()? {
            None => return Ok(()),
            Some(Unfinished::Claimed { job: j, .. })
            | Some(Unfinished::Applying { job: j })
            | Some(Unfinished::Reporting { job: j, .. }) => j,
        };
        if other == job {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("job {other} is still open in the journal"),
            ))
        }
    }

    /// Records `job` (`kind` is `trust`, `apply` or `recipe`) as claimed.
    /// Call it before the claim is sent.
    pub fn claim(&self, job: u64, kind: &str) -> io::Result<()> {
        self.only(job)?;
        self.write(job, Phase::Claimed, None, Some(kind), None, None)
    }

    /// Records `job` as `applying`. Call it before Terraform starts.
    pub fn begin(&self, job: u64) -> io::Result<()> {
        self.only(job)?;
        self.write(job, Phase::Applying, None, Some("apply"), None, None)
    }

    /// Records that a recipe's command is about to start for `job`. From
    /// here until a result is recorded, a restart cannot tell whether the
    /// command ran, and reports an unknown outcome.
    pub fn begin_recipe(&self, job: u64) -> io::Result<()> {
        self.only(job)?;
        self.write(job, Phase::Applying, None, Some("recipe"), None, None)
    }

    /// Records that Terraform returned for `job`, with `result` (`applied`
    /// or a failure category).
    pub fn end(&self, job: u64, result: &str) -> io::Result<()> {
        self.only(job)?;
        self.write(job, Phase::Done, Some(result), Some("apply"), None, None)
    }

    /// Records the result to report for `job` (a finish result name) before
    /// it is sent.
    pub fn report(&self, job: u64, result: &str, failure: Option<&Failure>) -> io::Result<()> {
        self.report_run(job, result, failure, None)
    }

    /// The run report recorded with the result that is waiting to be
    /// delivered, if there is one. Only a recipe's result has one.
    pub fn reported_run(&self) -> io::Result<Option<RunView>> {
        Ok(self
            .read()?
            .filter(|entry| entry.phase == Phase::Reporting)
            .and_then(|entry| entry.run))
    }

    /// [`Journal::report`], with a recipe's run report to send along. With
    /// `run` absent the entry is exactly what `report` always wrote.
    pub fn report_run(
        &self,
        job: u64,
        result: &str,
        failure: Option<&Failure>,
        run: Option<&RunView>,
    ) -> io::Result<()> {
        self.only(job)?;
        let failure = failure.map(|f| JournalFailure {
            category: f.category.clone(),
            addresses: f.addresses.clone(),
            detail: f.detail.clone(),
            errors: f.errors.clone(),
        });
        self.write(
            job,
            Phase::Reporting,
            Some(result),
            None,
            failure,
            run.cloned(),
        )
    }

    /// Closes `job`'s entry: its result was delivered or permanently
    /// refused, or its claim never happened. Does nothing for another job.
    pub fn close(&self, job: u64) -> io::Result<()> {
        let Some(entry) = self.read()? else {
            return Ok(());
        };
        if entry.job != job.to_string() || entry.phase == Phase::Done {
            return Ok(());
        }
        self.write(
            job,
            Phase::Done,
            entry.result.as_deref(),
            entry.kind.as_deref(),
            None,
            None,
        )
    }

    fn write(
        &self,
        job: u64,
        phase: Phase,
        result: Option<&str>,
        kind: Option<&str>,
        failure: Option<JournalFailure>,
        run: Option<RunView>,
    ) -> io::Result<()> {
        if let Some(dir) = self.path.parent() {
            DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        }
        let entry = state::Journal {
            job: job.to_string(),
            phase,
            result: result.map(str::to_string),
            kind: kind.map(str::to_string),
            failure,
            run,
        };
        let bytes = serde_json::to_vec(&entry).map_err(io::Error::other)?;
        write_atomic(&self.path, &bytes)
    }
}

/// What `nonce.json` holds: the job a recipe scope was submitted for, the
/// runner nonce drawn for it, and whether an approval over that nonce was
/// already acted on.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Submitted {
    job: String,
    runner_nonce: String,
    used: bool,
}

/// One recipe job's `nonce.json`: the runner's own record that binds an
/// approval to one job, once.
///
/// The approver signs the runner nonce with the scope. The runner records
/// the nonce here, for the job, before it submits the scope
/// ([`NonceRecord::submit`]); after it has verified an approval and before
/// it starts anything it marks the nonce used ([`NonceRecord::spend`]),
/// which succeeds only for that job, that nonce, and only the first time.
/// So an approval is acted on for the job it was drawn for and no other,
/// and at most once, whatever the daemon hands over and however often.
///
/// The file holds one job. A recipe job's lives in that job's directory,
/// like its journal, so the records of two jobs of one recipe never meet,
/// and is removed with the directory when the job is over. With the
/// Terraform check on, a project has one too, in its own directory, for the
/// last trust submitted; it stays. Either is written whole and synced before
/// either call returns.
#[derive(Debug, Clone)]
pub struct NonceRecord {
    path: PathBuf,
}

impl NonceRecord {
    pub fn new(paths: &ProjectPaths) -> NonceRecord {
        NonceRecord {
            path: paths.nonce_json(),
        }
    }

    fn read(&self) -> io::Result<Option<Submitted>> {
        let bytes = match std::fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| invalid("nonce.json is unreadable"))
    }

    fn write(&self, entry: &Submitted) -> io::Result<()> {
        if let Some(dir) = self.path.parent() {
            DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        }
        let bytes = serde_json::to_vec(entry).map_err(io::Error::other)?;
        write_atomic(&self.path, &bytes)
    }

    /// Records `runner_nonce` as the one drawn for `job`, not yet used,
    /// replacing whatever the job's record held. Call it before the scope
    /// is submitted. What keeps an approval to one job and one use is
    /// [`NonceRecord::spend`], which takes only this job's record, this
    /// nonce, unused; this call compares nothing.
    pub fn submit(&self, job: u64, runner_nonce: &str) -> io::Result<()> {
        self.write(&Submitted {
            job: job.to_string(),
            runner_nonce: runner_nonce.to_string(),
            used: false,
        })
    }

    /// Marks `runner_nonce` used for `job`. Succeeds only when the record
    /// holds exactly this job and this nonce, unused; the mark is on disk
    /// before this returns. Call it after the approval verified and before
    /// anything is started. The two ways it fails are kept apart: the
    /// record says no ([`SpendError::Refused`]), or the record could not be
    /// read or written ([`SpendError::Io`]). Nothing may start after either.
    pub fn spend(&self, job: u64, runner_nonce: &str) -> Result<(), SpendError> {
        let Some(mut entry) = self.read().map_err(SpendError::Io)? else {
            return Err(SpendError::Refused("no runner nonce is recorded"));
        };
        if entry.job != job.to_string() || entry.runner_nonce != runner_nonce {
            return Err(SpendError::Refused(
                "the recorded runner nonce is for another job",
            ));
        }
        if entry.used {
            return Err(SpendError::Refused("the runner nonce was already used"));
        }
        entry.used = true;
        self.write(&entry).map_err(SpendError::Io)
    }
}

/// Why [`NonceRecord::spend`] did not mark a nonce used.
#[derive(Debug)]
pub enum SpendError {
    /// The record holds another job, another nonce, a nonce already used,
    /// or nothing: this approval is not to be acted on.
    Refused(&'static str),
    /// The record could not be read or written: a fault of this runner's
    /// own storage, not of the approval.
    Io(io::Error),
}

impl std::fmt::Display for SpendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SpendError::Refused(why) => f.write_str(why),
            SpendError::Io(e) => write!(f, "{e}"),
        }
    }
}

/// A project's `used-plans.json`: the digest of every saved plan an approval
/// was spent on.
///
/// An apply's signed scope holds no nonce of the runner's, so what keeps an
/// approval to one use is the plan it names: whatever job the daemon hands
/// it over for, and in whatever form the signature comes, that plan has had
/// its one apply. The file only grows, by one line per checked apply.
#[derive(Debug, Clone)]
pub struct UsedPlans {
    path: PathBuf,
}

impl UsedPlans {
    pub fn new(paths: &ProjectPaths) -> UsedPlans {
        UsedPlans {
            path: paths.used_plans_json(),
        }
    }

    /// Marks `plan` used, on disk before this returns. Fails as
    /// [`NonceRecord::spend`] does; a file that is there and cannot be read
    /// is never taken for an empty one.
    pub fn spend(&self, plan: &str) -> Result<(), SpendError> {
        let mut used: Vec<String> = match std::fs::read(&self.path) {
            Ok(b) => serde_json::from_slice(&b)
                .map_err(|_| SpendError::Io(invalid("used-plans.json is unreadable")))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(SpendError::Io(e)),
        };
        if used.iter().any(|p| p == plan) {
            return Err(SpendError::Refused("the plan was already applied"));
        }
        used.push(plan.to_string());
        let bytes = serde_json::to_vec(&used).map_err(|e| SpendError::Io(io::Error::other(e)))?;
        if let Some(dir) = self.path.parent() {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(SpendError::Io)?;
        }
        write_atomic(&self.path, &bytes).map_err(SpendError::Io)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_runner_nonce_is_spent_once_for_its_own_job_only() {
        let dir = tempfile::tempdir().unwrap();
        let paths = ProjectPaths::for_recipe(dir.path(), "dns-record-delete").unwrap();
        let record = NonceRecord::new(&paths);
        let (n1, n2) = ("1".repeat(64), "2".repeat(64));

        // Nothing recorded: nothing can be spent.
        assert!(record.spend(7, &n1).is_err());

        record.submit(7, &n1).unwrap();
        assert_eq!(
            std::fs::read_to_string(paths.nonce_json()).unwrap(),
            format!(r#"{{"job":"7","runner_nonce":"{n1}","used":false}}"#)
        );
        // Another job, or another nonce, cannot spend it.
        assert!(record.spend(8, &n1).is_err());
        assert!(record.spend(7, &n2).is_err());
        // Its own job can, once.
        record.spend(7, &n1).unwrap();
        assert!(record.spend(7, &n1).is_err(), "a second time is refused");
        // The next job's nonce replaces the record, and the old one is gone.
        record.submit(8, &n2).unwrap();
        assert!(record.spend(7, &n1).is_err());
        record.spend(8, &n2).unwrap();

        // Each refusal above is the record saying no, not a storage fault.
        assert!(matches!(record.spend(8, &n2), Err(SpendError::Refused(_))));
        assert!(matches!(record.spend(7, &n1), Err(SpendError::Refused(_))));

        // A record that cannot be read refuses both, never a clean start,
        // and is told apart from the record saying no.
        std::fs::write(paths.nonce_json(), b"{").unwrap();
        assert!(matches!(record.spend(8, &n2), Err(SpendError::Io(_))));
        // A new submit compares nothing with what the record held (since
        // M7 a record belongs to one job, so there is no earlier job's
        // nonce in it to compare with): it replaces the record, and only
        // the job and nonce it names can be spent afterward.
        let n3 = "3".repeat(64);
        record.submit(10, &n3).unwrap();
        assert!(matches!(record.spend(8, &n2), Err(SpendError::Refused(_))));
        record.spend(10, &n3).unwrap();

        // The journal beside it is untouched by any of this.
        assert!(!paths.journal_json().exists());
    }
    use crate::runner::state;

    #[test]
    fn two_jobs_of_one_recipe_keep_their_journals_and_nonces_apart() {
        // Backlog B33. Before, both were one file per recipe: the second
        // submit replaced the first job's nonce, and the second claim was
        // refused while the first was open.
        let dir = tempfile::tempdir().unwrap();
        let recipe = ProjectPaths::for_recipe(dir.path(), "fan-out").unwrap();
        let job = |id| ProjectPaths::for_recipe_job(dir.path(), "fan-out", id).unwrap();
        let (n7, n8) = ("7".repeat(64), "8".repeat(64));
        NonceRecord::new(&job(7)).submit(7, &n7).unwrap();
        NonceRecord::new(&job(8)).submit(8, &n8).unwrap();
        Journal::new(&job(7)).claim(7, "recipe").unwrap();
        Journal::new(&job(8)).claim(8, "recipe").unwrap();
        // Each spends its own nonce, once, and not the other's.
        assert!(NonceRecord::new(&job(8)).spend(8, &n7).is_err());
        assert!(NonceRecord::new(&job(8)).spend(7, &n7).is_err());
        NonceRecord::new(&job(7)).spend(7, &n7).unwrap();
        NonceRecord::new(&job(8)).spend(8, &n8).unwrap();
        assert!(NonceRecord::new(&job(7)).spend(7, &n7).is_err());
        Journal::new(&job(7)).begin_recipe(7).unwrap();
        assert_eq!(
            Journal::new(&job(8)).unfinished().unwrap(),
            Some(Unfinished::Claimed {
                job: 8,
                kind: "recipe".into()
            }),
            "untouched by the other job's start"
        );
        assert_eq!(recipe_job_ids(&recipe).unwrap(), (vec![7, 8], vec![]));
        // Nothing is written where a runner from before kept its one job.
        assert!(!recipe.journal_json().exists() && !recipe.nonce_json().exists());

        // A job that is over is forgotten whole, and its nonce with it.
        forget_recipe_job(&job(7)).unwrap();
        forget_recipe_job(&job(7)).unwrap();
        assert_eq!(recipe_job_ids(&recipe).unwrap().0, [8]);
        assert!(matches!(
            NonceRecord::new(&job(7)).spend(7, &n7),
            Err(SpendError::Refused(_))
        ));
        assert_eq!(Journal::new(&job(7)).unfinished().unwrap(), None);
    }

    #[test]
    fn only_a_directory_named_by_a_job_id_is_a_jobs_state() {
        let dir = tempfile::tempdir().unwrap();
        let recipe = ProjectPaths::for_recipe(dir.path(), "fan-out").unwrap();
        assert_eq!(
            recipe_job_ids(&recipe).unwrap(),
            (vec![], vec![]),
            "no jobs/"
        );
        let jobs = recipe.recipe_jobs_dir();
        for name in ["12", "3", "007", "+4", "x", "18446744073709551616"] {
            std::fs::create_dir_all(jobs.join(name)).unwrap();
        }
        std::fs::write(jobs.join("5"), b"a file, not a directory").unwrap();
        let (ids, stray) = recipe_job_ids(&recipe).unwrap();
        assert_eq!(ids, [3, 12], "in order");
        assert_eq!(stray, ["+4", "007", "18446744073709551616", "5", "x"]);
    }

    fn read(j: &Journal) -> state::Journal {
        serde_json::from_slice(&std::fs::read(&j.path).unwrap()).unwrap()
    }

    #[test]
    fn journal_reports_started_job_as_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let paths = ProjectPaths::new(dir.path(), "web").unwrap();
        let j = Journal::new(&paths);
        assert_eq!(j.pending_unknown().unwrap(), None, "no journal yet");

        j.begin(42).unwrap();
        assert_eq!(j.pending_unknown().unwrap(), Some(42));
        let entry = read(&j);
        assert_eq!(entry.job, "42");
        assert_eq!(entry.phase, state::Phase::Applying);
        assert_eq!(entry.result, None);
        // A restart reads the same file and sees the same unknown job.
        assert_eq!(Journal::new(&paths).pending_unknown().unwrap(), Some(42));

        j.end(42, "applied").unwrap();
        assert_eq!(j.pending_unknown().unwrap(), None);
        let entry = read(&j);
        assert_eq!(entry.phase, state::Phase::Done);
        assert_eq!(entry.result.as_deref(), Some("applied"));
    }

    #[test]
    fn journal_end_for_another_job_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let j = Journal::new(&ProjectPaths::new(dir.path(), "web").unwrap());
        j.begin(7).unwrap();
        assert!(j.end(8, "applied").is_err());
        assert!(j.claim(8, "apply").is_err());
        assert!(j.report(8, "applied", None).is_err());
        assert_eq!(j.pending_unknown().unwrap(), Some(7));
    }

    #[test]
    fn claim_report_close_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let paths = ProjectPaths::new(dir.path(), "web").unwrap();
        let j = Journal::new(&paths);
        j.claim(3, "trust").unwrap();
        assert_eq!(
            j.unfinished().unwrap(),
            Some(Unfinished::Claimed {
                job: 3,
                kind: "trust".into()
            })
        );
        let f = Failure {
            category: "runner_restarted".into(),
            addresses: vec!["a.b".into()],
            detail: None,
            errors: Vec::new(),
        };
        j.report(3, "apply_failed", Some(&f)).unwrap();
        assert_eq!(
            Journal::new(&paths).unfinished().unwrap(),
            Some(Unfinished::Reporting {
                job: 3,
                result: "apply_failed".into(),
                failure: Some(f),
            })
        );
        j.close(4).unwrap();
        assert!(
            j.unfinished().unwrap().is_some(),
            "another job's close is a no-op"
        );
        j.close(3).unwrap();
        assert_eq!(j.unfinished().unwrap(), None);
        // A new job may now claim.
        j.claim(4, "apply").unwrap();
    }

    #[test]
    fn a_failed_plans_error_text_survives_the_journal() {
        let dir = tempfile::tempdir().unwrap();
        let paths = ProjectPaths::new(dir.path(), "web").unwrap();
        let j = Journal::new(&paths);
        j.claim(5, "apply").unwrap();
        let f = Failure {
            category: "plan_failed".into(),
            addresses: vec!["a.b".into()],
            detail: None,
            errors: vec!["a.b: boom: bad".into(), "second".into()],
        };
        j.report(5, "plan_failed", Some(&f)).unwrap();
        assert_eq!(
            Journal::new(&paths).unfinished().unwrap(),
            Some(Unfinished::Reporting {
                job: 5,
                result: "plan_failed".into(),
                failure: Some(f),
            })
        );
    }

    #[test]
    fn an_old_journal_line_without_errors_still_loads() {
        let dir = tempfile::tempdir().unwrap();
        let paths = ProjectPaths::new(dir.path(), "web").unwrap();
        let path = paths.journal_json();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            r#"{"job":"6","phase":"reporting","result":"apply_failed","failure":{"category":"x","addresses":["a.b"],"detail":null}}"#,
        )
        .unwrap();
        let Some(Unfinished::Reporting { failure, .. }) =
            Journal::new(&paths).unfinished().unwrap()
        else {
            panic!("not a reporting entry");
        };
        assert_eq!(failure.unwrap().errors, Vec::<String>::new());
    }

    fn report_of(fields: &[(&str, &str)]) -> RunView {
        RunView {
            exit_status: Some(0),
            duration_ms: 1500,
            fields: fields
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    #[test]
    fn a_recipe_claim_run_and_report_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let paths = ProjectPaths::for_recipe(dir.path(), "dns-record-delete").unwrap();
        assert_eq!(
            paths.journal_json(),
            dir.path().join("recipes/dns-record-delete/journal.json"),
            "a recipe's journal is not under projects/"
        );
        let j = Journal::new(&paths);
        j.claim(5, "recipe").unwrap();
        assert_eq!(
            j.unfinished().unwrap(),
            Some(Unfinished::Claimed {
                job: 5,
                kind: "recipe".into()
            })
        );
        assert_eq!(j.reported_run().unwrap(), None);
        j.begin_recipe(5).unwrap();
        assert_eq!(
            j.unfinished().unwrap(),
            Some(Unfinished::Applying { job: 5 })
        );
        assert_eq!(read(&j).kind.as_deref(), Some("recipe"));
        let run = report_of(&[("record_id", "abc123")]);
        j.report_run(5, "ran", None, Some(&run)).unwrap();
        // A restart reads the result and the run report back.
        let again = Journal::new(&paths);
        assert_eq!(
            again.unfinished().unwrap(),
            Some(Unfinished::Reporting {
                job: 5,
                result: "ran".into(),
                failure: None,
            })
        );
        assert_eq!(again.reported_run().unwrap(), Some(run));
        j.close(5).unwrap();
        assert_eq!(j.unfinished().unwrap(), None);
        assert_eq!(j.reported_run().unwrap(), None, "gone once delivered");
        // Another job's entry is refused while one is open.
        j.claim(6, "recipe").unwrap();
        assert!(j.begin_recipe(7).is_err());
    }

    /// The journal as a runner from before recipes reads it: the same
    /// fields, without `run`.
    #[derive(serde::Deserialize)]
    struct OlderJournal {
        job: String,
        phase: state::Phase,
        result: Option<String>,
        #[serde(default)]
        kind: Option<String>,
        #[serde(default)]
        failure: Option<state::JournalFailure>,
    }

    #[test]
    fn a_terraform_entry_is_the_bytes_it_was_and_an_older_runner_reads_a_recipe_entry() {
        let dir = tempfile::tempdir().unwrap();
        let project = ProjectPaths::new(dir.path(), "web").unwrap();
        let j = Journal::new(&project);
        // Each Terraform phase, byte for byte as before recipes existed.
        j.claim(3, "apply").unwrap();
        assert_eq!(
            std::fs::read_to_string(&j.path).unwrap(),
            r#"{"job":"3","phase":"claimed","result":null,"kind":"apply"}"#
        );
        j.begin(3).unwrap();
        assert_eq!(
            std::fs::read_to_string(&j.path).unwrap(),
            r#"{"job":"3","phase":"applying","result":null,"kind":"apply"}"#
        );
        j.end(3, "applied").unwrap();
        assert_eq!(
            std::fs::read_to_string(&j.path).unwrap(),
            r#"{"job":"3","phase":"done","result":"applied","kind":"apply"}"#
        );
        j.report(3, "applied", None).unwrap();
        assert_eq!(
            std::fs::read_to_string(&j.path).unwrap(),
            r#"{"job":"3","phase":"reporting","result":"applied"}"#
        );
        let f = Failure {
            category: "terraform_failed".into(),
            addresses: Vec::new(),
            detail: None,
            errors: Vec::new(),
        };
        j.report(3, "apply_failed", Some(&f)).unwrap();
        assert_eq!(
            std::fs::read_to_string(&j.path).unwrap(),
            r#"{"job":"3","phase":"reporting","result":"apply_failed","failure":{"category":"terraform_failed","addresses":[],"detail":null}}"#
        );
        j.close(3).unwrap();
        assert_eq!(
            std::fs::read_to_string(&j.path).unwrap(),
            r#"{"job":"3","phase":"done","result":"apply_failed"}"#
        );

        // A recipe's entry, with its run report, parses as the older shape:
        // the field that runner does not know is passed over.
        let recipe = Journal::new(&ProjectPaths::for_recipe(dir.path(), "rotate-logs").unwrap());
        recipe.claim(9, "recipe").unwrap();
        recipe
            .report_run(9, "ran", None, Some(&report_of(&[("id", "x1")])))
            .unwrap();
        let text = std::fs::read_to_string(&recipe.path).unwrap();
        assert!(
            text.contains(r#""run":{"exit_status":0,"duration_ms":1500,"fields":{"id":"x1"}}"#)
        );
        let older: OlderJournal = serde_json::from_str(&text).unwrap();
        assert_eq!(older.job, "9");
        assert_eq!(older.phase, state::Phase::Reporting);
        assert_eq!(older.result.as_deref(), Some("ran"));
        assert!(older.kind.is_none() && older.failure.is_none());
        // And it is nowhere a project's journal is looked for.
        assert!(!dir.path().join("projects/rotate-logs").exists());
    }

    #[test]
    fn unreadable_journal_is_an_error_not_a_clean_start() {
        let dir = tempfile::tempdir().unwrap();
        let paths = ProjectPaths::new(dir.path(), "web").unwrap();
        let j = Journal::new(&paths);
        j.begin(1).unwrap();
        std::fs::write(paths.journal_json(), b"{\"job\":").unwrap();
        assert!(j.pending_unknown().is_err());
        assert!(j.unfinished().is_err());
        std::fs::write(
            paths.journal_json(),
            br#"{"job":"x","phase":"applying","result":null}"#,
        )
        .unwrap();
        assert!(j.pending_unknown().is_err());
    }
}
