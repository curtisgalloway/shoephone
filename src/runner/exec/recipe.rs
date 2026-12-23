// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! Running one recipe, beside Terraform's path and sharing its sandbox, its
//! resolver, its log and its streaming loop.
//!
//! What the command gets:
//!
//! - its program, copied from the bytes that were hashed (see
//!   [`run_recipe`]);
//! - the rendered argument list, and nothing else on the command line;
//! - an environment of exactly the recipe's `env`, with secrets resolved by
//!   the root process. No `PATH`, no `HOME`;
//! - its job directory as the working directory, or, for a recipe with a
//!   source, the exported source tree, read-only, with one writable
//!   directory beside it (see [`run_recipe_in_tree`]);
//! - standard input on `/dev/null`, standard output and standard error going to the
//!   root-only log, and descriptor 3 for result fields.
//!
//! What comes back is a [`RecipeRun`]: the exit status, the run time, and
//! the result fields that passed [`filter_results`]. Nothing the command
//! wrote to standard output or standard error is in it. The streaming loop
//! hands back Terraform's `-json` text for Terraform's own use; here that
//! text is dropped at once and no field of `RecipeRun` can hold it.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use ssh_key::sha2::{Digest, Sha256};

use super::log::open_log;
use super::sandbox::{
    RecipeFds, Streaming, hold_result_fd, launch_recipe, recipe_command, recipe_sandbox_supported,
    run_streaming_with,
};
use super::secret::{MIN_MASK_CHARS, recipe_env_name_allowed};
use super::{
    Resolved, hash_file, hex, open_regular, plain_path, refuse, remove_if_present, resolve,
};
use crate::job::Failure;
use crate::runner::POLICY_VERSION;
use crate::runner::config::{ProjectConfig, RunnerConfig};
use crate::runner::recipe::Recipe;
use crate::runner::schema::{self, Kind, Val};
use crate::text::readable;

/// Largest program file a recipe may name.
const MAX_PROGRAM_BYTES: u64 = 512 * 1024 * 1024;
/// Most bytes read from the result descriptor. A command that writes more
/// gets no result fields at all.
pub(super) const MAX_RESULT_BYTES: usize = 16 * 1024;
/// Most lines accepted from the result descriptor, with the same rule.
pub(super) const MAX_RESULT_LINES: usize = 64;
/// Longest result value, in characters.
pub(super) const MAX_RESULT_VALUE_CHARS: usize = 256;
/// How long the result descriptor may stay open after the command has
/// exited (a process it left behind can hold it) before the fields are
/// given up.
const RESULT_GRACE: Duration = Duration::from_secs(2);
/// Most bytes of one run's standard output and standard error that the log keeps.
/// A recipe's output has no known size, and a command that loops could
/// otherwise fill the log disk for as long as its timeout. Past the limit
/// the log gets one line saying so and the rest is read and thrown away, so
/// the command is never held up by it.
pub(super) const MAX_RECIPE_LOG_BYTES: u64 = 8 * 1024 * 1024;
/// The name of the program copy in the job directory when the tests run
/// without the sandbox.
#[cfg(any(test, feature = "test-hooks"))]
const DIRECT_PROGRAM: &str = "recipe-program";

/// One job's run of a recipe.
#[derive(Debug, Clone, Copy)]
pub struct RecipeJob<'a> {
    pub id: u64,
    /// The one directory the command can write, absolute. It must exist
    /// and belong to the recipe's user (see [`recipe_owner`]). For a recipe
    /// with no source it is the job directory and the command runs in it.
    /// For a recipe with a source it is the job directory's `work`, and
    /// the command runs in the source tree beside it, which it can only
    /// read (see [`run_recipe_in_tree`]): `work` is `../work` from there.
    pub dir: &'a Path,
}

/// What one run of a recipe produced. There is no field for anything the
/// command printed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipeRun {
    /// The command's exit status; `None` when a signal ended it, which
    /// includes the kill at its timeout.
    pub exit_status: Option<i32>,
    /// True when the command outlived its timeout and was killed with
    /// everything it started.
    pub timed_out: bool,
    pub duration: Duration,
    /// Declared result fields that passed [`filter_results`]. Empty unless
    /// the command exited 0.
    pub result: BTreeMap<String, String>,
}

impl RecipeRun {
    pub fn success(&self) -> bool {
        self.exit_status == Some(0) && !self.timed_out
    }
}

/// Takes descriptor 3 for the life of this process, on `/dev/null` (see
/// [`hold_result_fd`]). A runner with recipes calls it once at start, before
/// it opens a connection or starts a worker thread, so that when several
/// workers start commands at once none of them can find 3 free. Every
/// launch still makes the same call itself.
pub fn reserve_result_descriptor() {
    hold_result_fd();
}

/// Who must own a recipe's job directory: the recipe's user, or `None` when
/// the tests run without the sandbox. Refuses a user that resolves to
/// uid 0.
pub fn recipe_owner(recipe: &Recipe) -> Result<Option<(u32, u32)>, Failure> {
    Ok(launch_recipe(recipe.user())?.owner())
}

/// Resolves the recipe's `env` in the root process, each distinct secret
/// reference once, by the same `secret_command` call Terraform's values
/// use. Only `env` and `masks` of the answer are filled.
pub fn resolve_recipe(cfg: &RunnerConfig, recipe: &Recipe) -> Result<Resolved, Failure> {
    if !recipe.env().keys().all(|n| recipe_env_name_allowed(n)) {
        return Err(refuse("env_name_refused"));
    }
    // A project with nothing but the recipe's env, so the resolver that
    // Terraform's values go through is the only one there is.
    let stand_in = ProjectConfig {
        path: String::new(),
        terraform_version: String::new(),
        backend_config: BTreeMap::new(),
        env: recipe.env().clone(),
        variables: BTreeMap::new(),
        schema_file: String::new(),
    };
    resolve(cfg, &stand_in)
}

// ---------------------------------------------------------------------
// The program

/// A close-on-exec duplicate of `fd` numbered 10 or above, clear of the
/// standard streams and of the result descriptor.
fn fd_clear_of_result(fd: BorrowedFd<'_>) -> io::Result<OwnedFd> {
    // SAFETY: fcntl on a descriptor the caller holds open; the result is a
    // new descriptor that nothing else owns.
    let new = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 10) };
    if new < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: new was just created and is owned only here.
    Ok(unsafe { OwnedFd::from_raw_fd(new) })
}

/// Copies the recipe's program into a file with no name, in the root-only
/// state directory, hashing the bytes as they are copied. Returns the copy,
/// rewound, and the SHA-256 of what it holds. Nothing else can open the
/// copy, so the hash stays true of it whatever happens to the file the path
/// names.
fn stage_program(
    cfg: &RunnerConfig,
    recipe: &Recipe,
    job: &RecipeJob,
) -> io::Result<(File, String)> {
    let mut source = open_regular(recipe.program(), true)?;
    let path = cfg.state_dir.join(format!(
        "recipe-program-{}-{}.tmp",
        std::process::id(),
        job.id
    ));
    remove_if_present(&path)?;
    let mut copy = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)?;
    std::fs::remove_file(&path)?;
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = source.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_PROGRAM_BYTES {
            return Err(io::Error::other("program too large"));
        }
        hash.update(&buf[..n]);
        copy.write_all(&buf[..n])?;
    }
    copy.seek(SeekFrom::Start(0))?;
    Ok((copy, hex(&hash.finalize())))
}

/// Puts the verified program in the job directory, executable, for a run
/// without bwrap to start. Exists only for the tests.
#[cfg(any(test, feature = "test-hooks"))]
fn materialize_program(verified: &File, dest: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    super::materialize(verified, dest)?;
    std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o700))
}

// ---------------------------------------------------------------------
// Result fields

/// Each declared result field as a string check: the field's pattern,
/// compiled by the schema's anchoring compiler so it judges the whole
/// value, and the length limit.
fn result_kinds(recipe: &Recipe) -> Result<BTreeMap<String, Kind>, Failure> {
    recipe
        .result()
        .iter()
        .map(|(name, pattern)| {
            let allowed =
                schema::compile(name, pattern).map_err(|_| refuse("recipe_result_pattern"))?;
            let kind = Kind::Str {
                allowed,
                max_len: MAX_RESULT_VALUE_CHARS,
            };
            Ok((name.clone(), kind))
        })
        .collect()
}

/// True when `raw` contains a whole resolved secret of
/// [`MIN_MASK_CHARS`] or more characters, compared as bytes, so a secret
/// that spans lines is found too.
fn raw_holds_a_secret(raw: &[u8], resolved: &Resolved) -> bool {
    resolved.masks.iter().any(|m| {
        let secret = m.expose().as_bytes();
        m.expose().chars().count() >= MIN_MASK_CHARS
            && raw.windows(secret.len()).any(|w| w == secret)
    })
}

/// Every line of [`MIN_MASK_CHARS`] or more characters of every resolved
/// secret, without a carriage return at its end. A value holding one of
/// these holds part of a secret that has several lines.
fn secret_lines(resolved: &Resolved) -> Vec<&str> {
    resolved
        .masks
        .iter()
        .flat_map(|m| m.expose().split('\n'))
        .map(|line| line.trim_end_matches('\r'))
        .filter(|line| line.chars().count() >= MIN_MASK_CHARS)
        .collect()
}

/// The result fields worth reporting, out of what the command wrote to its
/// result descriptor, and how many lines were dropped.
///
/// `raw` is hostile: the command may be relaying text from anywhere. A line
/// is kept only when all of these hold:
///
/// - it is UTF-8 and reads `name=value`, split at the first `=`;
/// - `name` is a declared result field;
/// - `value` is at most [`MAX_RESULT_VALUE_CHARS`] characters, holds no
///   control, invisible, blank look-alike or text-direction character (the
///   rule the daemon holds a reported value to, [`readable`]), and matches
///   the field's whole pattern;
/// - `value` does not contain a resolved secret of 8 or more characters,
///   nor any one line of 8 or more characters of a secret that has several
///   lines;
/// - no other line names the same field. A field written twice is dropped
///   whole, so which line wins is never a question.
///
/// More than [`MAX_RESULT_BYTES`] bytes or [`MAX_RESULT_LINES`] lines drops
/// everything. So does a resolved secret of 8 or more characters anywhere
/// in `raw`, across lines or not: a secret with a newline in it could never
/// be found in one line, and a command that wrote a secret to its result
/// descriptor is not one to take any field from.
pub(super) fn filter_results(
    raw: &[u8],
    fields: &BTreeMap<String, Kind>,
    resolved: &Resolved,
) -> (BTreeMap<String, String>, usize) {
    let lines: Vec<&[u8]> = raw
        .split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
        .collect();
    if raw.len() > MAX_RESULT_BYTES
        || lines.len() > MAX_RESULT_LINES
        || raw_holds_a_secret(raw, resolved)
    {
        return (BTreeMap::new(), lines.len());
    }
    let secret_lines = secret_lines(resolved);
    let mut kept: BTreeMap<String, String> = BTreeMap::new();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut dropped = 0;
    for line in lines {
        let pair = std::str::from_utf8(line)
            .ok()
            .and_then(|text| text.split_once('='));
        let Some((name, value)) = pair else {
            dropped += 1;
            continue;
        };
        let Some((declared, kind)) = fields.get_key_value(name) else {
            dropped += 1;
            continue;
        };
        if !seen.insert(declared.as_str()) {
            // Written twice: this line goes, and so does the first one.
            dropped += 1;
            if kept.remove(name).is_some() {
                dropped += 1;
            }
            continue;
        }
        // The second half is the daemon's own rule for a reported value
        // (`crate::text::readable`). A value that broke it would have the
        // daemon refuse the whole finish, and a run that succeeded would end
        // `outcome_unknown`; it is dropped here like any value that does not
        // fit.
        let fits = schema::check(name, kind, &Val::Str(value.to_string())).is_ok()
            && readable(value, MAX_RESULT_VALUE_CHARS);
        if !fits || resolved.reveals(value) || secret_lines.iter().any(|l| value.contains(l)) {
            dropped += 1;
            continue;
        }
        kept.insert(name.to_string(), value.to_string());
    }
    (kept, dropped)
}

// ---------------------------------------------------------------------
// Running

fn recipe_env(resolved: &Resolved) -> Vec<(String, String)> {
    resolved
        .env
        .iter()
        .map(|(k, v)| (k.clone(), v.expose().to_string()))
        .collect()
}

/// Runs `recipe` with `args`, the list [`Recipe::render`] returned for the
/// approved values, and waits up to the recipe's `timeout_minutes`.
///
/// `signed_definition` is the definition digest in the scope the approver
/// signed. The program file is copied once into a private file while its
/// bytes are hashed; the recipe's definition digest is taken with that hash,
/// and unless it equals `signed_definition` nothing runs and the refusal is
/// `recipe_changed`. The copy is what the sandbox executes, mounted
/// read-only at the program's path, so the bytes that run are the bytes
/// that were hashed.
///
/// `Err` means nothing was started. `Ok` means the command was started; its
/// end is in the [`RecipeRun`]. A timeout kills the command's whole process
/// group. The log is `log_dir/<recipe>/<job>.log`, root-only, and holds
/// what the command wrote to standard output and standard error, up to
/// [`MAX_RECIPE_LOG_BYTES`] of it.
pub fn run_recipe(
    cfg: &RunnerConfig,
    recipe: &Recipe,
    job: &RecipeJob,
    args: &[String],
    signed_definition: &str,
    resolved: &Resolved,
) -> Result<RecipeRun, Failure> {
    let timeout = Duration::from_secs(u64::from(recipe.timeout_minutes()) * 60);
    run_recipe_at(
        cfg,
        recipe,
        job,
        None,
        args,
        signed_definition,
        resolved,
        timeout,
        MAX_RECIPE_LOG_BYTES,
    )
}

/// [`run_recipe`] for a recipe that runs from a source tree. `tree` is the
/// exported tree, absolute; the caller has just hashed it against the
/// signed digest. It is the command's working directory, mounted read-only
/// in the sandbox, and `job.dir` is the one directory the command can
/// write. When the tests run without the sandbox the command runs in the
/// tree itself and nothing makes it read-only.
pub fn run_recipe_in_tree(
    cfg: &RunnerConfig,
    recipe: &Recipe,
    job: &RecipeJob,
    tree: &Path,
    args: &[String],
    signed_definition: &str,
    resolved: &Resolved,
) -> Result<RecipeRun, Failure> {
    let timeout = Duration::from_secs(u64::from(recipe.timeout_minutes()) * 60);
    run_recipe_at(
        cfg,
        recipe,
        job,
        Some(tree),
        args,
        signed_definition,
        resolved,
        timeout,
        MAX_RECIPE_LOG_BYTES,
    )
}

#[cfg(test)]
fn run_recipe_within(
    cfg: &RunnerConfig,
    recipe: &Recipe,
    job: &RecipeJob,
    args: &[String],
    signed_definition: &str,
    resolved: &Resolved,
    timeout: Duration,
) -> Result<RecipeRun, Failure> {
    run_recipe_capped(
        cfg,
        recipe,
        job,
        args,
        signed_definition,
        resolved,
        timeout,
        MAX_RECIPE_LOG_BYTES,
    )
}

/// [`run_recipe`] with its two limits given: how long the command may run,
/// and how many bytes of its output the log keeps.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn run_recipe_capped(
    cfg: &RunnerConfig,
    recipe: &Recipe,
    job: &RecipeJob,
    args: &[String],
    signed_definition: &str,
    resolved: &Resolved,
    timeout: Duration,
    log_cap: u64,
) -> Result<RecipeRun, Failure> {
    run_recipe_at(
        cfg,
        recipe,
        job,
        None,
        args,
        signed_definition,
        resolved,
        timeout,
        log_cap,
    )
}

/// [`run_recipe_capped`] with the working directory given: `tree`, a source
/// tree, or the job directory when there is none.
#[allow(clippy::too_many_arguments)]
fn run_recipe_at(
    cfg: &RunnerConfig,
    recipe: &Recipe,
    job: &RecipeJob,
    tree: Option<&Path>,
    args: &[String],
    signed_definition: &str,
    resolved: &Resolved,
    timeout: Duration,
    log_cap: u64,
) -> Result<RecipeRun, Failure> {
    let launch = launch_recipe(recipe.user())?;
    if launch.uses_bwrap() {
        recipe_sandbox_supported(&cfg.bwrap)?;
    }
    // Before any descriptor of this job's is opened, so none of them is the
    // one that ends up holding number 3.
    hold_result_fd();
    if !plain_path(job.dir) || !job.dir.is_dir() {
        return Err(refuse("path_refused"));
    }
    if tree.is_some_and(|t| !plain_path(t) || !t.is_dir()) {
        return Err(refuse("path_refused"));
    }
    if !resolved.env.iter().all(|(k, _)| recipe_env_name_allowed(k))
        || !resolved.tf_vars.is_empty()
        || !resolved.backend.is_empty()
    {
        return Err(refuse("env_name_refused"));
    }
    let fields = result_kinds(recipe)?;
    let (program, program_sha256) =
        stage_program(cfg, recipe, job).map_err(|_| refuse("recipe_program_unreadable"))?;
    if recipe.definition_digest_for(&program_sha256) != signed_definition {
        return Err(refuse("recipe_changed"));
    }
    let program_fd =
        fd_clear_of_result(program.as_fd()).map_err(|_| refuse("recipe_program_unreadable"))?;

    // Without bwrap to mount the verified bytes, the tests run a copy of
    // them from the job directory.
    #[cfg(any(test, feature = "test-hooks"))]
    let direct_program = job.dir.join(DIRECT_PROGRAM);
    #[cfg(any(test, feature = "test-hooks"))]
    if launch.is_direct() {
        materialize_program(&program, &direct_program)
            .map_err(|_| refuse("recipe_program_unreadable"))?;
    }
    #[cfg(any(test, feature = "test-hooks"))]
    let executable: &Path = if launch.is_direct() {
        &direct_program
    } else {
        recipe.program()
    };
    #[cfg(not(any(test, feature = "test-hooks")))]
    let executable: &Path = recipe.program();

    let mut log =
        open_log(&cfg.log_dir, recipe.name(), job.id).map_err(|_| refuse("log_unavailable"))?;
    writeln!(log, "== recipe {} {:?}", recipe.name(), args)
        .map_err(|_| refuse("log_unavailable"))?;

    // The result pipe. A thread reads it from before the command starts, so
    // the command never waits on a full pipe, and reads past the limit only
    // to throw the rest away.
    let unavailable = |_| refuse("recipe_unavailable");
    let (mut reader, writer) = io::pipe().map_err(unavailable)?;
    let result_fd = fd_clear_of_result(writer.as_fd()).map_err(unavailable)?;
    drop(writer);
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut raw = Vec::new();
        let _ = (&mut reader)
            .take(MAX_RESULT_BYTES as u64 + 1)
            .read_to_end(&mut raw);
        let _ = io::copy(&mut reader, &mut io::sink());
        let _ = tx.send(raw);
    });

    let argv: Vec<OsString> = args.iter().map(OsString::from).collect();
    let limits = Streaming::recipe(log_cap);
    let started = Instant::now();
    #[cfg(any(test, feature = "test-hooks"))]
    let mut spawn_tries = 0;
    let ended = loop {
        let env = recipe_env(resolved);
        let cmd = recipe_command(
            cfg,
            launch,
            job.dir,
            tree,
            executable,
            &argv,
            &env,
            RecipeFds {
                program: program_fd.as_raw_fd(),
                result: result_fd.as_raw_fd(),
            },
        );
        drop(env);
        let ended = run_streaming_with(cmd, &mut log, timeout, &limits);
        // A file written a moment ago can fail to start with "text file
        // busy" while another thread's child still holds it open. Only the
        // run without bwrap starts a file this process wrote.
        #[cfg(any(test, feature = "test-hooks"))]
        if launch.is_direct()
            && spawn_tries < 5
            && matches!(&ended, Err(f) if f.category == "terraform_unavailable")
        {
            spawn_tries += 1;
            std::thread::sleep(Duration::from_millis(20));
            continue;
        }
        break ended;
    };
    let duration = started.elapsed();
    // Our copy of the write end must close before the reader can finish.
    drop(result_fd);
    drop(program_fd);
    #[cfg(any(test, feature = "test-hooks"))]
    if launch.is_direct() {
        let _ = remove_if_present(&direct_program);
    }

    // Only the exit status is taken from what the streaming loop returns.
    // The text it kept for Terraform is dropped here.
    let (exit_status, timed_out) = match ended {
        Ok(output) => (output.code, false),
        Err(f) if f.category == "terraform_timeout" => (None, true),
        Err(_) => return Err(refuse("recipe_unavailable")),
    };
    let mut run = RecipeRun {
        exit_status,
        timed_out,
        duration,
        result: BTreeMap::new(),
    };
    if !run.success() {
        return Ok(run);
    }
    let note = match rx.recv_timeout(RESULT_GRACE) {
        Ok(raw) => {
            let (kept, dropped) = filter_results(&raw, &fields, resolved);
            let names: Vec<&str> = kept.keys().map(String::as_str).collect();
            let note = format!("== result: kept {names:?}, dropped {dropped} lines");
            run.result = kept;
            note
        }
        Err(_) => "== result: none, the result descriptor was still open".to_string(),
    };
    // The command has already run, so a log failure must not change the
    // result.
    if writeln!(log, "{note}").is_err() || log.sync_all().is_err() {
        eprintln!("shoephone-runner: log_write_failed");
    }
    Ok(run)
}

/// The `finish` result for what [`run_recipe`] returned: `ran` for exit
/// status 0; otherwise `recipe_failed`, with category `exit_status` and the
/// status as the detail, `timeout`, `signal`, or the refusal's own category
/// when nothing was started.
pub fn recipe_finish_result(
    outcome: &Result<RecipeRun, Failure>,
) -> (&'static str, Option<Failure>) {
    let failed = |category: &str, detail: Option<String>| {
        let mut f = refuse(category);
        f.detail = detail;
        ("recipe_failed", Some(f))
    };
    match outcome {
        Ok(run) if run.success() => ("ran", None),
        Ok(run) if run.timed_out => failed("timeout", None),
        Ok(run) => match run.exit_status {
            Some(status) => failed("exit_status", Some(status.to_string())),
            None => failed("signal", None),
        },
        Err(f) => ("recipe_failed", Some(f.clone())),
    }
}

// ---------------------------------------------------------------------
// Pinned context

/// The SHA-256 over what a recipe request was prepared with: the runner's
/// policy version, the sandbox program (its path and its contents), the ids
/// the recipe's user resolves to, and the recipe's definition digest, which
/// covers the program file. Record it when the scope is submitted and check
/// it at claim with [`check_recipe_context`].
pub fn recipe_context_digest(cfg: &RunnerConfig, recipe: &Recipe) -> Result<String, Failure> {
    let launch = launch_recipe(recipe.user())?;
    let (bwrap, ids) = if launch.uses_bwrap() {
        let hash = hash_file(&cfg.bwrap, true).map_err(|_| refuse("context_unavailable"))?;
        let ids = launch
            .owner()
            .map_or("self".to_string(), |(uid, gid)| format!("{uid}:{gid}"));
        (hash, ids)
    } else {
        // Only the tests run without bwrap.
        ("unused".to_string(), "unused".to_string())
    };
    let definition = recipe.definition_digest()?;
    let mut h = Sha256::new();
    let mut field = |label: &str, value: &str| {
        h.update(format!("{label} {}\n", value.len()));
        h.update(value);
        h.update("\n");
    };
    field("context", "shoephone-recipe-context-v1");
    field("policy_version", &POLICY_VERSION.to_string());
    field("bwrap_path", &cfg.bwrap.display().to_string());
    field("bwrap", &bwrap);
    field("user_ids", &ids);
    field("definition", &definition);
    Ok(hex(&h.finalize()))
}

/// Refuses `context_changed` when the recipe's context differs from the
/// digest recorded at submit. Run it at claim, before [`run_recipe`].
pub fn check_recipe_context(
    cfg: &RunnerConfig,
    recipe: &Recipe,
    recorded: &str,
) -> Result<(), Failure> {
    if recipe_context_digest(cfg, recipe)? == recorded {
        Ok(())
    } else {
        Err(refuse("context_changed"))
    }
}

#[cfg(test)]
mod tests;
