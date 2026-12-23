// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! A recipe's source tree: the head of one branch of one git remote,
//! fetched and exported into the job directory, and the digest of what was
//! exported.
//!
//! The remote and the branch come from the runner's configuration, never
//! from a request. What the remote serves is hostile all the same: a
//! repository's history, names, attributes and size are whatever its
//! authors pushed. So:
//!
//! - **git never runs as root.** Every git command runs as `review_user`
//!   (the unprivileged user that already reviews trust archives), in its
//!   own process group, with a time limit that kills the group, a limit on
//!   the size of any file it writes, standard input on `/dev/null`, and an
//!   environment of only what [`git`] sets: no system or user
//!   configuration, no prompt, no credential helper, no hook, no replace
//!   object, no lazy fetch, and only the one transport the configured
//!   remote needs.
//! - **git never writes the tree.** There is no checkout. `git archive`
//!   writes a tar stream to a pipe and the root process unpacks it with
//!   the trust archive's own unpacker ([`tree::unpack_stream`]), which
//!   refuses a symlink, a hard link, a device, a FIFO, a path that leaves
//!   the directory, a hostile name, and anything past its bounds on bytes,
//!   entries and time. A submodule is an empty directory in that stream; a
//!   Git LFS pointer file is exported as the pointer.
//! - **what is signed is what was exported.** The tree digest is taken by
//!   the root process from the files on disk ([`tree::whole_tree`]), not
//!   from anything git says, and taken again at claim. The commit id and
//!   the subject line are what git reported; they are shown to the
//!   approver and are not in the signed bytes.
//!
//! **Nothing git wrote is kept.** Each fetch gets a new, empty repository
//! in a directory made for that job (`<job dir>/fetch`, the review user's),
//! and the directory is removed when the export has ended, however it
//! ended. There is no mirror between jobs, so nothing a fetch (or anything
//! else running as the review user) leaves behind can steer a later one,
//! and nothing is shared between jobs or threads.
//!
//! **Who owns what.** The job directory stays root's (0711). The exported
//! tree, `<job dir>/tree`, is written by the root process and stays root's:
//! directories 0750, files 0640 or 0750, group the recipe's user's, so that
//! user can read it and nobody but root can change it, from the end of the
//! export to the end of the job. The recipe's user gets one directory of
//! its own, `<job dir>/work`, empty. At claim the worker hashes the tree
//! again, where only root could have written it, and the sandbox mounts it
//! read-only as the command's working directory.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, DirBuilder};
use std::io::{self, Read};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

use super::give::give;
use super::refuse;
use super::sandbox::{cloexec_from, settle_before_fork, sweep_end, verify_dropped, worker_ids};
use super::secret::{exited_unreaped, kill_group};
use crate::job::Failure;
use crate::runner::config::RunnerConfig;
use crate::runner::tree::{self, Limits};
use crate::text::{clean_subject, commit_id, printable};

/// The directory of a job directory that holds a recipe's exported source
/// tree. The command runs in it.
pub const TREE_DIR: &str = "tree";
/// The directory of a job directory that is the recipe's user's own: empty
/// at the start, writable, and gone with the job.
pub const WORK_DIR: &str = "work";
/// The directory of a job directory that holds the repository of one fetch.
/// The review user's; removed when the export has ended.
const FETCH_DIR: &str = "fetch";
const REPOSITORY: &str = "repo.git";
/// The one ref a fetch writes.
const HEAD_REF: &str = "refs/shoephone/head";
/// Most bytes kept of what a git command wrote to standard error, for the
/// runner's own log.
const MAX_STDERR_BYTES: u64 = 4096;
/// Most bytes read of a small answer (a commit id, a subject line).
const MAX_ANSWER_BYTES: u64 = 4096;
/// How long a reader may go on after its command has ended (a process the
/// command left behind can hold the pipe) before its text is given up.
const READER_GRACE: Duration = Duration::from_secs(2);
/// Most bytes of zero padding accepted after a tar stream's end marker. git
/// pads to a record of 10,240 bytes.
const MAX_TAR_PADDING: u64 = 64 * 1024;
/// The longest one fetch and export may hold the runner's loop, whatever a
/// recipe's `fetch_timeout_seconds` says: half the daemon's default limit
/// on planning (10 minutes). That bounds one stall and no more. The daemon
/// counts its planning limit from a job's creation, so jobs queued behind
/// repeated stalls can still age out, and a job that waited behind one can
/// still be fetching when the daemon gives it up; the state check after
/// the fetch in `plan_recipe` is what stops a submit for such a job.
pub const MAX_SOURCE_STALL: Duration = Duration::from_secs(300);

/// True for a `fetch_timeout_seconds` a recipe may set: at least 1, and
/// small enough that [`SourceLimits::worst_case`] stays within
/// [`MAX_SOURCE_STALL`].
pub fn fetch_timeout_ok(seconds: u32) -> bool {
    let limits = SourceLimits::with_fetch_timeout(Duration::from_secs(u64::from(seconds)));
    seconds >= 1 && limits.worst_case() <= MAX_SOURCE_STALL
}

/// The largest `fetch_timeout_seconds` [`fetch_timeout_ok`] allows.
pub fn max_fetch_timeout_seconds() -> u32 {
    let fixed = SourceLimits::with_fetch_timeout(Duration::ZERO).worst_case();
    u32::try_from(MAX_SOURCE_STALL.saturating_sub(fixed).as_secs()).unwrap_or(0)
}

/// What the fetch's repository is made with: no hooks, and an attributes
/// file that outranks every `.gitattributes` in a commit. See
/// [`ATTRIBUTES`].
const TEMPLATE_DIR: &str = "template";

/// `info/attributes` of every fetch's repository. git gives this file the
/// highest precedence of all attribute sources ("gitattributes"(5): "Git
/// consults `$GIT_DIR/info/attributes` file (which has the highest
/// precedence)"; "git-archive"(1) names it as where attributes "that
/// should apply while archiving any tree" go), so for every path it turns
/// off what a commit's own `.gitattributes` could otherwise ask of
/// `git archive`: leaving a file out (`export-ignore`), expanding
/// `$Format:$` text, which can start a signature check (`export-subst`),
/// re-encoding (`working-tree-encoding`), `$Id$` (`ident`), line-ending
/// conversion (`text`, `eol`) and a filter program (`filter`). What is
/// exported is then byte for byte what was committed.
const ATTRIBUTES: &str = "* -export-ignore -export-subst -working-tree-encoding -ident -text -eol -filter -diff -merge\n";

/// The bounds on one fetch and export.
#[derive(Debug, Clone)]
pub struct SourceLimits {
    /// Longest the fetch may take before its process group is killed.
    pub fetch_timeout: Duration,
    /// Longest each small git command (`init`, `rev-parse`, `log`) may
    /// take.
    pub step_timeout: Duration,
    /// Largest file a git command may write: the size of one pack.
    pub pack_bytes: u64,
    /// Most bytes the fetch's repository may hold, and most files. It is
    /// measured while git runs, and git's process group is killed when
    /// either is passed: the file-size limit bounds one file, and these
    /// bound how many.
    pub repo_bytes: u64,
    pub repo_files: usize,
    /// The exported tree's bounds on bytes, entries and time. The same
    /// values as a trust archive's, except the time.
    pub tree: Limits,
}

impl SourceLimits {
    /// The limits for a recipe whose `fetch_timeout_seconds` is `fetch`:
    /// a pack of at most 128 MiB (twice the tree's unpacked bound, so that
    /// no tree within the bound fails for its pack), a repository of at
    /// most 160 MiB in at most 500 files (a fetch is kept as one pack, so
    /// a real one has a few dozen), 10 s for each small command, and the
    /// trust archive's bounds on the tree (64 MiB, 10,000 entries) with
    /// 30 s to export it.
    pub fn with_fetch_timeout(fetch: Duration) -> SourceLimits {
        let tree = Limits {
            timeout: Duration::from_secs(30),
            ..Limits::default()
        };
        SourceLimits {
            fetch_timeout: fetch,
            step_timeout: Duration::from_secs(10),
            pack_bytes: 2 * tree.unpacked_bytes,
            repo_bytes: 2 * tree.unpacked_bytes + 32 * 1024 * 1024,
            repo_files: 500,
            tree,
        }
    }

    /// The longest [`fetch_source`] can take: the stall the polling thread
    /// can see for one job with a source.
    pub fn worst_case(&self) -> Duration {
        // init, fetch, rev-parse, log, export; and each may wait out the
        // reader grace twice.
        self.fetch_timeout + 3 * self.step_timeout + self.tree.timeout + 10 * READER_GRACE
    }
}

/// What a fetch pinned: the digest the approver signs, and the two texts
/// the approver is shown beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pinned {
    /// The [`tree::digest`] of the exported tree.
    pub tree: String,
    /// The commit id, as [`commit_id`] allows it.
    pub commit: String,
    /// The commit's subject line, as [`clean_subject`] left it.
    pub subject: String,
}

/// The one git transport a configured remote needs, or `None` for a remote
/// this runner does not fetch: `https` for `https://`, `file` for
/// `file:///` and an absolute path. Nothing else. Plain `http://` and
/// `git://` are refused (neither authenticates the server). `ssh://` and
/// `user@host:path` are refused: no key is handled for a fetch, and git's
/// ssh would use whatever SSH files the review user happens to have.
/// Anything with `::` in it is refused, which is how git spells a remote
/// helper (`ext::` runs a command). And any remote that could carry a
/// credential is refused: a user part (`https://token@host/...`), a query
/// (`?token=...`) or a fragment. A remote is an argument of a command,
/// which every local user can read, and is written to logs.
pub fn source_transport(remote: &str) -> Option<&'static str> {
    if remote.contains("::") || remote.starts_with('-') || remote.contains(['?', '#']) {
        return None;
    }
    if let Some(rest) = remote.strip_prefix("https://") {
        let authority = rest.split('/').next().unwrap_or("");
        return (!authority.is_empty() && !authority.contains('@')).then_some("https");
    }
    let path = remote.strip_prefix("file://").unwrap_or(remote);
    (path.starts_with('/') && !path.contains("://") && !path.contains('@')).then_some("file")
}

/// True for a branch name that can sit in a refspec as written: 1 to 200
/// characters of `[A-Za-z0-9._/-]`, no empty, `.`-led or `.lock`-ended
/// segment, no `..`, and no leading `-`. Stricter than git's own rule, so
/// that a name can never add a second ref, a pattern or an option.
pub fn source_branch_ok(branch: &str) -> bool {
    (1..=200).contains(&branch.len())
        && !branch.starts_with('-')
        && !branch.contains("..")
        && branch
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b))
        && branch
            .split('/')
            .all(|s| !s.is_empty() && !s.starts_with('.') && !s.ends_with(".lock"))
}

/// For tests only: the state directory of every runner that has started a
/// git command, once per command.
#[cfg(any(test, feature = "test-hooks"))]
static GIT_RUNS: std::sync::Mutex<Vec<std::path::PathBuf>> = std::sync::Mutex::new(Vec::new());

/// For integration tests only: how many git commands have been started for
/// the runner whose state directory is `state_dir`. Exists only with
/// `test-hooks`.
#[cfg(any(test, feature = "test-hooks"))]
pub fn test_hooks_git_runs(state_dir: &Path) -> usize {
    GIT_RUNS
        .lock()
        .expect("git run list")
        .iter()
        .filter(|p| p.as_path() == state_dir)
        .count()
}

/// Who runs git and how.
struct Git<'a> {
    cfg: &'a RunnerConfig,
    /// `review_user`'s ids, or `None` when the tests run without the
    /// sandbox.
    owner: Option<(u32, u32)>,
    /// This fetch's own directory: git's working directory and its `HOME`.
    dir: &'a Path,
    transport: &'static str,
    limits: &'a SourceLimits,
}

impl Git<'_> {
    /// `git <settings> <args>` as the review user. The environment is
    /// cleared and then holds only what is set here; the settings are given
    /// on the command line, where they outrank the repository's own
    /// `config` file.
    fn command(&self, args: &[OsString]) -> Command {
        #[cfg(any(test, feature = "test-hooks"))]
        GIT_RUNS
            .lock()
            .expect("git run list")
            .push(self.cfg.state_dir.clone());
        let mut cmd = Command::new(&self.cfg.git);
        for setting in [
            // No hook, no file-system monitor program, no attributes file
            // from outside the repository.
            "core.hooksPath=/dev/null".to_string(),
            "core.fsmonitor=false".to_string(),
            "core.attributesFile=/dev/null".to_string(),
            // No credential helper: an empty value clears the list.
            "credential.helper=".to_string(),
            // Only the transport the configured remote needs. A redirect
            // or a submodule URL cannot bring in another.
            "protocol.allow=never".to_string(),
            format!("protocol.{}.allow=always", self.transport),
            "http.followRedirects=false".to_string(),
            // What arrives is checked before it is kept.
            "fetch.fsckObjects=true".to_string(),
            // What arrives is kept as one pack, however few objects it
            // holds, so the limit on one file's size bounds it.
            "fetch.unpackLimit=1".to_string(),
            "transfer.unpackLimit=1".to_string(),
            "fetch.recurseSubmodules=false".to_string(),
            "submodule.recurse=false".to_string(),
            // Nothing is started in the background.
            "gc.auto=0".to_string(),
            "maintenance.auto=false".to_string(),
            "log.showSignature=false".to_string(),
            // No signature is ever checked; if something asked for one,
            // the program that would be started does nothing.
            "gpg.program=/usr/bin/true".to_string(),
            "gpg.x509.program=/usr/bin/true".to_string(),
            "gpg.ssh.program=/usr/bin/true".to_string(),
            "core.pager=cat".to_string(),
        ] {
            cmd.arg("-c").arg(setting);
        }
        cmd.args(args)
            .current_dir(self.dir)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.dir)
            .env("LC_ALL", "C")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_ASKPASS", "")
            .env("SSH_ASKPASS", "")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_LFS_SKIP_SMUDGE", "1")
            .env("GIT_PAGER", "cat")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        if let Some((uid, gid)) = self.owner {
            cmd.uid(uid).gid(gid);
        }
        let owner = self.owner;
        let limit = libc::rlimit {
            rlim_cur: self.limits.pack_bytes as libc::rlim_t,
            rlim_max: self.limits.pack_bytes as libc::rlim_t,
        };
        // Worked out here, before the fork: the child may not call getrlimit.
        let sweep_end = sweep_end();
        // SAFETY: the closure calls only async-signal-safe functions
        // (getuid and friends, fcntl, the close_range system call,
        // setrlimit) and does not allocate.
        unsafe {
            cmd.pre_exec(move || {
                if let Some((uid, gid)) = owner {
                    verify_dropped(uid, gid)?;
                }
                // git gets its three standard streams and nothing else:
                // whatever this process was started with or some library
                // opened without close-on-exec closes at exec.
                cloexec_from(3, sweep_end);
                // git and everything it starts can write no file larger
                // than this: a pack that would be is the end of the fetch.
                if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        cmd
    }

    fn spawn(&self, args: &[OsString]) -> Result<Child, Failure> {
        settle_before_fork();
        self.command(args)
            .spawn()
            .map_err(|_| refuse("source_unavailable"))
    }

    /// Runs one git command to its end, its time limit, or the moment this
    /// fetch's directory goes over its bounds, and returns how it ended
    /// with at most [`MAX_ANSWER_BYTES`] of its standard output. However it
    /// ended, everything it started is killed before it is reaped.
    fn run(&self, args: &[OsString], timeout: Duration) -> Result<(End, Vec<u8>), Failure> {
        let mut child = self.spawn(args)?;
        let out = drain(child.stdout.take(), MAX_ANSWER_BYTES);
        let err = drain(child.stderr.take(), MAX_STDERR_BYTES);
        let deadline = Instant::now() + timeout;
        let stopped = loop {
            if exited_unreaped(child.id()) {
                break None;
            }
            if self.over_its_bounds() {
                break Some(End::TooLarge);
            }
            if Instant::now() >= deadline {
                break Some(End::TimedOut);
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let end = end_group(&mut child, stopped);
        let stdout = out.recv_timeout(READER_GRACE).unwrap_or_default();
        log_stderr(args, end, &err);
        Ok((end, stdout))
    }

    /// True when this fetch's directory holds more bytes or more files than
    /// it may.
    fn over_its_bounds(&self) -> bool {
        let (bytes, files) = usage(self.dir);
        bytes > self.limits.repo_bytes || files > self.limits.repo_files
    }
}

/// How a git command ended.
#[derive(Debug, Clone, Copy)]
enum End {
    Exited(ExitStatus),
    /// Killed at its time limit.
    TimedOut,
    /// Killed because the fetch's directory went over its bounds.
    TooLarge,
}

impl End {
    fn success(self) -> bool {
        matches!(self, End::Exited(s) if s.success())
    }
}

/// Ends a git command: kills its whole process group and then reaps it.
/// The command has either exited by itself and not been reaped yet
/// (`stopped` is `None`), so its process id and its group's id cannot have
/// been given to anything else, or is being stopped for the reason given.
/// Either way nothing it started (a transport helper, a program an
/// attribute or a configuration named) outlives it.
fn end_group(child: &mut Child, stopped: Option<End>) -> End {
    stop_group(child);
    match (child.wait(), stopped) {
        (_, Some(why)) => why,
        (Ok(status), None) => End::Exited(status),
        // It cannot be said to have succeeded.
        (Err(_), None) => End::TimedOut,
    }
}

/// Kills a git command and everything in its process group. The command
/// must not have been reaped. A command stopped in its first moments may
/// not have made its own group yet, and a signal to that group then
/// reaches nothing; so the command itself is signaled as well, by its
/// process id, and then the group once more, for anything it started in
/// between.
fn stop_group(child: &mut Child) {
    kill_group(child.id());
    let _ = child.kill();
    kill_group(child.id());
}

/// [`stop_group`] for a thread that has only the process id. The caller
/// keeps the command unreaped until that thread has been joined.
fn stop_group_of(pid: u32) {
    kill_group(pid);
    if let Ok(pid) = i32::try_from(pid) {
        // SAFETY: kill has no memory preconditions; the process is this
        // one's own child and has not been reaped.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
    }
    kill_group(pid);
}

/// Reads `pipe` on a thread of its own: at most `cap` bytes are kept and
/// the rest is read and thrown away, so the command never waits on a full
/// pipe. The kept bytes arrive on the returned channel at end of file.
fn drain<R: Read + Send + 'static>(pipe: Option<R>, cap: u64) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        if let Some(mut pipe) = pipe {
            let _ = (&mut pipe).take(cap).read_to_end(&mut kept);
            let _ = io::copy(&mut pipe, &mut io::sink());
        }
        let _ = tx.send(kept);
    });
    rx
}

/// One line in the runner's own log for a git command that did not end
/// well: its first argument, how it ended, and what it wrote to standard
/// error, made printable and cut. The text is the remote's as much as
/// git's, so it goes nowhere else.
fn log_stderr(args: &[OsString], end: End, err: &mpsc::Receiver<Vec<u8>>) {
    let text = err.recv_timeout(READER_GRACE).unwrap_or_default();
    if end.success() {
        return;
    }
    let verb = args
        .iter()
        .find(|a| !a.to_string_lossy().starts_with('-'))
        .map(|a| a.to_string_lossy().into_owned())
        .unwrap_or_default();
    let text: String = printable(&String::from_utf8_lossy(&text).replace('\n', " | "))
        .chars()
        .take(500)
        .collect();
    let ended = match end {
        End::TimedOut => "killed at its time limit".to_string(),
        End::TooLarge => "killed: its repository went over its size limit".to_string(),
        End::Exited(s) => s.to_string(),
    };
    eprintln!("shoephone-runner: git {verb}: {ended}: {text}");
}

/// The bytes and the number of entries under `dir`, without following a
/// symlink; what cannot be read counts as nothing.
fn usage(dir: &Path) -> (u64, usize) {
    let Ok(entries) = fs::read_dir(dir) else {
        return (0, 0);
    };
    entries
        .filter_map(|e| e.ok())
        .map(|e| match fs::symlink_metadata(e.path()) {
            Ok(m) if m.is_dir() => {
                let (bytes, files) = usage(&e.path());
                (bytes, files + 1)
            }
            Ok(m) => (m.len(), 1),
            Err(_) => (0, 1),
        })
        .fold((0, 0), |(b, f), (bytes, files)| {
            (b.saturating_add(bytes), f + files)
        })
}

/// Removes `path`, a file or a whole directory, without following a
/// symlink. An error unless nothing is there afterward.
fn remove(path: &Path) -> io::Result<()> {
    let gone = match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => Err(e),
    };
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(gone
            .err()
            .unwrap_or_else(|| io::Error::other("still there"))),
    }
}

/// A new directory `path`, with `mode`, replacing whatever was there.
fn fresh(path: &Path, mode: u32) -> io::Result<()> {
    remove(path)?;
    DirBuilder::new().mode(mode).create(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

/// Makes the exported tree what the recipe's user may read and nobody but
/// root may change: every directory 0750, every file 0640, or 0750 where
/// `modes` (what the unpack returned) says executable, and the group
/// `gid`. The owner stays root. Run by the root process on a tree only it
/// has been able to write, children before their directory, so nothing is
/// opened to the group before it is in its final state.
fn seal(dir: &Path, rel: &str, modes: &BTreeMap<String, u32>, gid: Option<u32>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| io::Error::other("a name is not UTF-8"))?;
        let path = entry.path();
        let rel = if rel.is_empty() {
            name
        } else {
            format!("{rel}/{name}")
        };
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            seal(&path, &rel, modes, gid)?;
            continue;
        }
        if !meta.is_file() {
            return Err(io::Error::other("not a regular file"));
        }
        let executable = modes.get(&rel).is_some_and(|m| m & 0o100 != 0);
        std::os::unix::fs::lchown(&path, None, gid)?;
        let mode = if executable { 0o750 } else { 0o640 };
        fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
    }
    std::os::unix::fs::lchown(dir, None, gid)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o750))
}

fn os(args: &[&str]) -> Vec<OsString> {
    args.iter().map(OsString::from).collect()
}

/// Fetches the head of `branch` from `remote` into a new repository of this
/// job's own and exports that commit's tree into the new directory
/// `job_dir/tree`. Returns the tree's digest with the commit id and subject
/// line. `recipe_gid` is the group of the recipe's user, which may read the
/// tree (`None` when the tests run without the sandbox).
///
/// `job_dir` is root's and stays root's; it is made 0711 here so the review
/// user can reach its fetch directory and, later, the recipe's user its
/// tree and its work directory. The fetch directory is removed before this
/// returns, whatever happened. On an error the caller discards the job
/// directory.
///
/// Refusals, each a category with no detail: `source_unavailable` (git
/// could not be started, or a directory could not be made),
/// `source_fetch_timeout`, `source_fetch_failed` (the remote, the branch,
/// the transport, a pack over the size limit, or objects that failed
/// git's checks), `source_too_large` (the repository went over its bounds
/// while it was fetched), `source_commit_unreadable`,
/// `source_export_timeout`, `source_export_failed`, `source_tree_refused`
/// (an entry that is not a regular file or a directory, a hostile name) and
/// `source_tree_too_large`.
pub fn fetch_source(
    cfg: &RunnerConfig,
    remote: &str,
    branch: &str,
    job_dir: &Path,
    recipe_gid: Option<u32>,
    limits: &SourceLimits,
) -> Result<Pinned, Failure> {
    let unavailable = |_| refuse("source_unavailable");
    let transport = source_transport(remote).ok_or_else(|| refuse("source_unavailable"))?;
    if !source_branch_ok(branch) {
        return Err(refuse("source_unavailable"));
    }
    let owner = worker_ids(&cfg.review_user).map_err(|_| refuse("source_unavailable"))?;
    fs::set_permissions(job_dir, fs::Permissions::from_mode(0o711)).map_err(unavailable)?;
    // What `git init` copies into the new repository: an attributes file
    // and nothing else. Root's, and read by the review user.
    let template = job_dir.join(TEMPLATE_DIR);
    let written = fresh(&template, 0o755)
        .and_then(|()| DirBuilder::new().mode(0o755).create(template.join("info")))
        .and_then(|()| fs::write(template.join("info/attributes"), ATTRIBUTES))
        .and_then(|()| {
            fs::set_permissions(template.join("info"), fs::Permissions::from_mode(0o755))
        })
        .and_then(|()| {
            fs::set_permissions(
                template.join("info/attributes"),
                fs::Permissions::from_mode(0o644),
            )
        });
    // A new, empty directory, made by root in a directory only root can
    // write, and then given to the review user.
    let dir = job_dir.join(FETCH_DIR);
    let git = Git {
        cfg,
        owner,
        dir: &dir,
        transport,
        limits,
    };
    let pinned = written
        .and_then(|()| fresh(&dir, 0o700))
        .map_err(unavailable)
        .and_then(|()| give(&dir, owner).map_err(|_| refuse("source_unavailable")))
        .and_then(|()| pin(&git, remote, branch, job_dir, &template, recipe_gid));
    // Whatever happened, nothing of the fetch stays: not for the recipe's
    // command to find, and not for the review user to keep writing. If it
    // cannot be removed the job does not go on.
    let removed = remove(&dir).and(remove(&template));
    match (pinned, removed) {
        (Ok(_), Err(e)) => {
            eprintln!("shoephone-runner: a fetch's directory could not be removed: {e}");
            Err(refuse("source_unavailable"))
        }
        (pinned, _) => pinned,
    }
}

fn pin(
    git: &Git,
    remote: &str,
    branch: &str,
    job_dir: &Path,
    template: &Path,
    recipe_gid: Option<u32>,
) -> Result<Pinned, Failure> {
    let limits = git.limits;
    let repository = git.dir.join(REPOSITORY);
    let git_dir = {
        let mut arg = OsString::from("--git-dir=");
        arg.push(&repository);
        arg
    };
    let mut args = os(&["init", "--quiet", "--bare"]);
    args.push({
        let mut arg = OsString::from("--template=");
        arg.push(template);
        arg
    });
    args.push(repository.clone().into());
    let (end, _) = git.run(&args, limits.step_timeout)?;
    if !end.success() {
        return Err(refuse("source_unavailable"));
    }

    // One commit, no tags, no submodules, into one ref of the runner's own.
    let mut args = vec![git_dir.clone()];
    args.extend(os(&[
        "fetch",
        "--quiet",
        "--no-tags",
        "--no-recurse-submodules",
        "--no-write-fetch-head",
        "--depth=1",
        "--",
        remote,
    ]));
    args.push(format!("+refs/heads/{branch}:{HEAD_REF}").into());
    match git.run(&args, limits.fetch_timeout)? {
        (End::TimedOut, _) => return Err(refuse("source_fetch_timeout")),
        (End::TooLarge, _) => return Err(refuse("source_too_large")),
        (end, _) if !end.success() => return Err(refuse("source_fetch_failed")),
        _ => {}
    }
    // The watch looks every 20 ms, and a fetch can end between two looks.
    // What it left is measured once more, so a repository over its bounds
    // is refused as that whether or not a look caught it.
    if git.over_its_bounds() {
        return Err(refuse("source_too_large"));
    }

    let unreadable = || refuse("source_commit_unreadable");
    let mut args = vec![git_dir.clone()];
    args.extend(os(&["rev-parse", "--verify", "--quiet"]));
    args.push(format!("{HEAD_REF}^{{commit}}").into());
    let (end, out) = git.run(&args, limits.step_timeout)?;
    let commit = String::from_utf8(out)
        .map_err(|_| unreadable())?
        .trim_end()
        .to_string();
    if !end.success() || !commit_id(&commit) {
        return Err(unreadable());
    }
    let mut args = vec![git_dir.clone()];
    args.extend(os(&["log", "-1", "--format=%s", &commit, "--"]));
    let (end, out) = git.run(&args, limits.step_timeout)?;
    if !end.success() {
        return Err(unreadable());
    }
    let subject = clean_subject(&String::from_utf8_lossy(&out));

    // Root's, and only root's, while it is written.
    let tree_dir = job_dir.join(TREE_DIR);
    fresh(&tree_dir, 0o700).map_err(|_| refuse("source_unavailable"))?;
    let mut args = vec![git_dir];
    args.extend(os(&["archive", "--format=tar", &commit]));
    let modes = export(git, &args, &tree_dir, &limits.tree)?;
    seal(&tree_dir, "", &modes, recipe_gid).map_err(|_| refuse("source_tree_refused"))?;
    let exported = tree::whole_tree(&tree_dir, &limits.tree).map_err(|f| {
        refuse(match f.category.as_str() {
            "tree_too_large" => "source_tree_too_large",
            _ => "source_tree_refused",
        })
    })?;
    Ok(Pinned {
        tree: tree::digest(&exported),
        commit,
        subject,
    })
}

/// Runs `git archive` and unpacks what it writes, as it writes it, into the
/// empty directory `into`. The root process is the only writer: git's part
/// is a tar stream on a pipe. Both the unpacker's refusal and git's exit
/// status count, so a stream cut short is not taken for a whole tree.
fn export(
    git: &Git,
    args: &[OsString],
    into: &Path,
    limits: &Limits,
) -> Result<BTreeMap<String, u32>, Failure> {
    let mut child = git.spawn(args)?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| refuse("source_unavailable"))?;
    let err = drain(child.stderr.take(), MAX_STDERR_BYTES);
    // The unpacker checks its deadline between reads; this ends a read
    // that never returns, by killing whoever holds the other end, and ends
    // a git that fills its own directory while it is supposed to be
    // writing to the pipe.
    let (done, watch) = mpsc::channel::<()>();
    let (pid, timeout) = (child.id(), limits.timeout);
    let (dir, max_bytes, max_files) = (
        git.dir.to_path_buf(),
        git.limits.repo_bytes,
        git.limits.repo_files,
    );
    let watchdog = std::thread::spawn(move || {
        let started = Instant::now();
        loop {
            match watch.recv_timeout(Duration::from_millis(50)) {
                Err(RecvTimeoutError::Timeout) => {}
                _ => return None,
            }
            let (bytes, files) = usage(&dir);
            let stop = if started.elapsed() >= timeout {
                Some(End::TimedOut)
            } else if bytes > max_bytes || files > max_files {
                Some(End::TooLarge)
            } else {
                None
            };
            if stop.is_some() {
                // Until the unpacker has let go of the pipe: one signal
                // that arrived too early must not leave it reading.
                loop {
                    stop_group_of(pid);
                    match watch.recv_timeout(Duration::from_millis(50)) {
                        Err(RecvTimeoutError::Timeout) => {}
                        _ => return stop,
                    }
                }
            }
        }
    });
    let unpacked = tree::unpack_stream(&mut stdout, into, limits).and_then(|modes| {
        // The unpacker stops at the archive's end marker. git pads what it
        // writes to a full record after that, and must be let finish, or
        // it dies writing to a closed pipe and its exit status says
        // nothing. Padding is zeros and less than one record; anything
        // else after the end is not a tar stream from git.
        let mut rest = Vec::new();
        let read = (&mut stdout)
            .take(MAX_TAR_PADDING + 1)
            .read_to_end(&mut rest);
        if read.is_err() || rest.len() as u64 > MAX_TAR_PADDING || rest.iter().any(|b| *b != 0) {
            return Err(refuse("archive_malformed"));
        }
        Ok(modes)
    });
    drop(stdout);
    if unpacked.is_err() {
        // Nothing more is wanted from it.
        stop_group_of(pid);
    }
    drop(done);
    // Joined before the child is reaped, so the watchdog can never signal
    // a process id that has been given to something else.
    let stopped = watchdog.join().unwrap_or(None);
    // Not reaped until its group has been killed, however it ended.
    let deadline = Instant::now() + READER_GRACE;
    let mut late = None;
    while stopped.is_none() && !exited_unreaped(pid) {
        if Instant::now() >= deadline {
            late = Some(End::TimedOut);
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let end = end_group(&mut child, stopped.or(late));
    log_stderr(args, end, &err);
    match (stopped, unpacked) {
        (Some(End::TooLarge), _) => Err(refuse("source_too_large")),
        (Some(_), _) => Err(refuse("source_export_timeout")),
        (None, Err(f)) => Err(refuse(match f.category.as_str() {
            "archive_entry_refused" => "source_tree_refused",
            "archive_too_large" => "source_tree_too_large",
            "archive_timeout" => "source_export_timeout",
            _ => "source_export_failed",
        })),
        (None, Ok(_)) if !end.success() => Err(refuse("source_export_failed")),
        (None, Ok(modes)) => Ok(modes),
    }
}

/// The digest of the source tree in `job_dir/tree` as it is now, by the
/// same walk and the same bounds as at the submit. The worker calls it at
/// claim, before a secret is resolved, and compares it with the digest the
/// approver signed. The tree is root's, so only root could have changed it
/// since; the check is made all the same, and it is what the signature is
/// held to. `Err` means the tree can no longer be hashed at all (it
/// is gone, or holds something a source tree may not), which is a changed
/// tree too.
pub fn source_tree_digest(job_dir: &Path) -> Result<String, Failure> {
    let limits = SourceLimits::with_fetch_timeout(Duration::ZERO).tree;
    tree::whole_tree(&job_dir.join(TREE_DIR), &limits).map(|t| tree::digest(&t))
}

#[cfg(test)]
mod tests;
