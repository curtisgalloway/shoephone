// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! Starting Terraform: bubblewrap as `terraform_user`, with output
//! streamed to the log and a timeout that kills the whole tree.

use std::ffi::{CString, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::RawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

use super::secret::kill_group;
use super::{Output, PLAN_FILE, refuse};
use crate::job::Failure;
use crate::runner::config::RunnerConfig;

/// How much of Terraform's stdout (the `-json` stream) is kept in memory.
/// The log keeps all of it.
const MAX_STDOUT_BYTES: usize = 16 * 1024 * 1024;

/// System paths bound read-only when present: CA bundles (Debian, and
/// Fedora/RHEL) and the resolver config.
const ETC_BINDS: [&str; 3] = ["/etc/ssl", "/etc/pki", "/etc/resolv.conf"];
/// The ones whose absence is worth a startup warning.
const ETC_EXPECTED: [&str; 2] = ["/etc/ssl", "/etc/resolv.conf"];

/// How Terraform is started. A deployed build has only `Sandboxed`. The
/// other variants and the switches that select them exist only under
/// `cfg(test)` or the `test-hooks` feature, and `shoephone-runner` refuses
/// to start when built with `test-hooks` (see RUNNER.md).
#[derive(Debug, Clone, Copy)]
pub(super) enum Launch {
    /// bwrap as `terraform_user`.
    Sandboxed { uid: u32, gid: u32 },
    /// Terraform run directly as the current user, without bwrap.
    #[cfg(any(test, feature = "test-hooks"))]
    Direct,
    /// bwrap as the current user, for the Linux-only sandbox check.
    #[cfg(any(test, feature = "test-hooks"))]
    #[allow(dead_code)]
    BwrapAsSelf,
}

impl Launch {
    /// Who must own the files the root process writes for Terraform, and
    /// who Terraform runs as.
    pub(super) fn owner(self) -> Option<(u32, u32)> {
        match self {
            Launch::Sandboxed { uid, gid } => Some((uid, gid)),
            #[cfg(any(test, feature = "test-hooks"))]
            _ => None,
        }
    }

    pub(super) fn uses_bwrap(self) -> bool {
        match self {
            Launch::Sandboxed { .. } => true,
            #[cfg(any(test, feature = "test-hooks"))]
            Launch::BwrapAsSelf => true,
            #[cfg(any(test, feature = "test-hooks"))]
            Launch::Direct => false,
        }
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub(super) fn is_direct(self) -> bool {
        matches!(self, Launch::Direct)
    }
}

#[cfg(test)]
thread_local! {
    /// Set by a unit test on its own thread.
    pub(super) static TEST_LAUNCH: std::cell::Cell<Option<Launch>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(any(test, feature = "test-hooks"))]
static TEST_HOOKS_NO_SANDBOX: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// For integration tests only: run Terraform directly, without bwrap or a
/// uid drop, for the rest of this process. Exists only with `test-hooks`.
#[cfg(any(test, feature = "test-hooks"))]
pub fn test_hooks_run_without_sandbox() {
    TEST_HOOKS_NO_SANDBOX.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// The uid and gid of `name`, from the password database.
fn lookup_user(name: &str) -> Option<(u32, u32)> {
    let cname = CString::new(name).ok()?;
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    // SAFETY: passwd is plain data; getpwnam_r fills it, pointing into buf.
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: every pointer is valid for the call and buf.len() is its size.
    let rc = unsafe {
        libc::getpwnam_r(
            cname.as_ptr(),
            &mut pwd,
            buf.as_mut_ptr(),
            buf.len(),
            &mut result,
        )
    };
    (rc == 0 && !result.is_null()).then_some((pwd.pw_uid, pwd.pw_gid))
}

pub(super) fn launch(cfg: &RunnerConfig) -> Result<Launch, Failure> {
    // The only bypasses, both absent from a deployed build.
    #[cfg(test)]
    if let Some(l) = TEST_LAUNCH.with(|c| c.get()) {
        return Ok(l);
    }
    #[cfg(any(test, feature = "test-hooks"))]
    if TEST_HOOKS_NO_SANDBOX.load(std::sync::atomic::Ordering::SeqCst) {
        return Ok(Launch::Direct);
    }
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return Err(refuse("sandbox_unavailable"));
    }
    match lookup_user(&cfg.terraform_user) {
        Some((uid, gid)) if uid != 0 && gid != 0 => Ok(Launch::Sandboxed { uid, gid }),
        _ => Err(refuse("sandbox_unavailable")),
    }
}

/// The uid and gid of a recipe's user. Refuses `recipe_user_root` when the
/// name resolves to uid 0 or gid 0, whatever it is called (loading a recipe
/// refuses only the name `root`), and `recipe_user_unknown` when there is no
/// such user.
pub(super) fn unprivileged_ids(user: &str) -> Result<(u32, u32), Failure> {
    match lookup_user(user) {
        Some((uid, gid)) if uid != 0 && gid != 0 => Ok((uid, gid)),
        Some(_) => Err(refuse("recipe_user_root")),
        None => Err(refuse("recipe_user_unknown")),
    }
}

/// How a recipe is started: bwrap as `user`, which is looked up now, at
/// launch. The two test bypasses are the same ones [`launch`] has.
pub(super) fn launch_recipe(user: &str) -> Result<Launch, Failure> {
    #[cfg(test)]
    if let Some(l) = TEST_LAUNCH.with(|c| c.get()) {
        return Ok(l);
    }
    #[cfg(any(test, feature = "test-hooks"))]
    if TEST_HOOKS_NO_SANDBOX.load(std::sync::atomic::Ordering::SeqCst) {
        return Ok(Launch::Direct);
    }
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return Err(refuse("sandbox_unavailable"));
    }
    let (uid, gid) = unprivileged_ids(user)?;
    Ok(Launch::Sandboxed { uid, gid })
}

/// The uid and gid a worker runs as and owns its job directory as: `user`
/// from the password database, never root. `None` when the tests run
/// without the sandbox, where every worker is the current user.
pub(super) fn worker_ids(user: &str) -> Result<Option<(u32, u32)>, Failure> {
    #[cfg(test)]
    if let Some(l) = TEST_LAUNCH.with(|c| c.get()) {
        return Ok(l.owner());
    }
    #[cfg(any(test, feature = "test-hooks"))]
    if TEST_HOOKS_NO_SANDBOX.load(std::sync::atomic::Ordering::SeqCst) {
        return Ok(None);
    }
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return Err(refuse("sandbox_unavailable"));
    }
    match lookup_user(user) {
        Some((uid, gid)) if uid != 0 && gid != 0 => Ok(Some((uid, gid))),
        _ => Err(refuse("sandbox_unavailable")),
    }
}

/// `program review-worker <job_dir>` as `uid`/`gid`, with an environment
/// of only `PATH=/usr/bin:/bin`, no stdin and no stdout, in its own
/// process group. The child refuses to exec unless the drop took.
pub(super) fn review_command(program: &Path, job_dir: &Path, uid: u32, gid: u32) -> Command {
    let mut cmd = Command::new(program);
    cmd.arg("review-worker")
        .arg(job_dir)
        .current_dir(job_dir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .process_group(0)
        .uid(uid)
        .gid(gid);
    // A build with test hooks refuses to start, the worker included, unless
    // this is set. A deployed build has neither the hooks nor this.
    #[cfg(feature = "test-hooks")]
    if let Some(allowed) = std::env::var_os("SHOEPHONE_RUNNER_ALLOW_TEST_HOOKS") {
        cmd.env("SHOEPHONE_RUNNER_ALLOW_TEST_HOOKS", allowed);
    }
    // SAFETY: the closure calls only async-signal-safe functions and does
    // not allocate.
    unsafe {
        cmd.pre_exec(move || verify_dropped(uid, gid));
    }
    cmd
}

/// Runs in the child after std has called setgid, setgroups(0) and setuid
/// (std ignores EPERM from setgroups, so this check is what makes the drop
/// certain): refuse to exec unless every id is the target and no
/// supplementary group is left.
pub(super) fn verify_dropped(uid: u32, gid: u32) -> io::Result<()> {
    // SAFETY: these only read the process credentials, and are
    // async-signal-safe, as a pre_exec closure requires.
    let dropped = unsafe {
        libc::getuid() == uid
            && libc::geteuid() == uid
            && libc::getgid() == gid
            && libc::getegid() == gid
            && libc::getgroups(0, std::ptr::null_mut()) == 0
    };
    if dropped {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(libc::EPERM))
    }
}

/// True for `bubblewrap X.Y...` at 0.8 or later, which has
/// `--disable-userns`.
pub(super) fn version_has_disable_userns(version: &str) -> bool {
    let Some(v) = version.split_whitespace().nth(1) else {
        return false;
    };
    let mut parts = v.split('.').map(|p| p.parse::<u32>().ok());
    match (parts.next().flatten(), parts.next().flatten()) {
        (Some(major), Some(minor)) => (major, minor) >= (0, 8),
        _ => false,
    }
}

static DISABLE_USERNS: OnceLock<bool> = OnceLock::new();

/// Whether this bwrap has `--disable-userns`, probed once per process.
fn disable_userns(bwrap: &Path) -> bool {
    *DISABLE_USERNS.get_or_init(|| {
        Command::new(bwrap)
            .arg("--version")
            .env_clear()
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()
            .filter(|o| o.status.success())
            .is_some_and(|o| version_has_disable_userns(&String::from_utf8_lossy(&o.stdout)))
    })
}

/// The startup check: probes bwrap and warns on stderr about missing
/// system files Terraform needs for TLS and DNS. Returns the warnings.
pub fn preflight(cfg: &RunnerConfig) -> Vec<String> {
    let mut warnings = Vec::new();
    if !disable_userns(&cfg.bwrap) {
        warnings.push(
            "bwrap lacks --disable-userns (needs 0.8 or later); the sandbox can create user namespaces"
                .to_string(),
        );
    }
    for p in ETC_EXPECTED {
        if !Path::new(p).exists() {
            warnings.push(format!(
                "{p} is missing; Terraform in the sandbox will lack it"
            ));
        }
    }
    for w in &warnings {
        eprintln!("shoephone-runner: warning: {w}");
    }
    warnings
}

/// The bwrap arguments before `--`. Nothing from the state dir, the
/// config, the key or the log dir is bound. `plan_fd` is the verified
/// plan, mounted read-only over `job_dir/plan.tfplan`. Environment values
/// are not here: a bwrap argument is readable in /proc by every local
/// user, so the environment is set on the bwrap process itself (cleared
/// first) and bwrap passes it through. That is why there is no
/// `--clearenv`.
pub(super) fn bwrap_args(
    cfg: &RunnerConfig,
    job_dir: &Path,
    plan_fd: Option<RawFd>,
) -> Vec<OsString> {
    let mut a = bwrap_base(cfg);
    for ro in [&cfg.terraform, &cfg.plugin_dir] {
        a.extend(["--ro-bind".into(), ro.into(), ro.into()]);
    }
    a.extend(["--bind".into(), job_dir.into(), job_dir.into()]);
    if let Some(fd) = plan_fd {
        a.extend([
            "--ro-bind-data".into(),
            fd.to_string().into(),
            job_dir.join(PLAN_FILE).into(),
        ]);
    }
    a.extend(["--chdir".into(), job_dir.into()]);
    a
}

/// The bwrap arguments every sandboxed command shares: the namespaces, the
/// dropped capabilities and the read-only system. No job directory, program
/// or credential is bound here.
///
/// The system is `/usr`, and `/bin`, `/sbin`, `/lib` and `/lib64` as the
/// host has them: on a merged-`/usr` system the four are symbolic links
/// into `/usr`, made again as links; a real directory is bound read-only;
/// one that is absent is left out. Without `/bin` a script that starts
/// `#!/bin/sh` has no interpreter.
fn bwrap_base(cfg: &RunnerConfig) -> Vec<OsString> {
    let mut a: Vec<OsString> = [
        "--die-with-parent",
        "--unshare-all",
        "--share-net",
        "--new-session",
        "--cap-drop",
        "ALL",
    ]
    .map(OsString::from)
    .into();
    if disable_userns(&cfg.bwrap) {
        a.extend(["--unshare-user", "--disable-userns"].map(OsString::from));
    }
    a.extend(
        [
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--ro-bind",
            "/usr",
            "/usr",
        ]
        .map(OsString::from),
    );
    for dir in ["/bin", "/sbin", "/lib", "/lib64"] {
        match std::fs::symlink_metadata(dir) {
            Ok(m) if m.file_type().is_symlink() => {
                if let Ok(target) = std::fs::read_link(dir) {
                    a.extend(["--symlink".into(), target.into(), dir.into()]);
                }
            }
            Ok(_) => a.extend(["--ro-bind", dir, dir].map(OsString::from)),
            Err(_) => {}
        }
    }
    for etc in ETC_BINDS {
        if Path::new(etc).exists() {
            a.extend(["--ro-bind", etc, etc].map(OsString::from));
        }
    }
    a
}

/// The bwrap arguments before `--` for a recipe: the shared base, the job
/// directory, and the verified program. `program_fd` holds the bytes that
/// were hashed; bwrap copies them into a read-only, executable file mounted
/// at the program's own path, so what runs is what was hashed whatever the
/// file on disk holds by then. Nothing of Terraform's is bound.
#[cfg(test)]
pub(super) fn recipe_bwrap_args(
    cfg: &RunnerConfig,
    job_dir: &Path,
    program: &Path,
    program_fd: RawFd,
) -> Vec<OsString> {
    recipe_bwrap_args_in(cfg, job_dir, None, program, program_fd)
}

/// [`recipe_bwrap_args`] for a recipe that may run from a source tree.
/// With `tree`, that directory is bound read-only at its own path and is
/// the command's working directory; `job_dir` is still the one writable
/// directory. The tree is root's on disk and read-only in the sandbox, so
/// the command can change it neither for itself nor for anything else.
/// Without `tree` the arguments are what they were before source trees.
pub(super) fn recipe_bwrap_args_in(
    cfg: &RunnerConfig,
    job_dir: &Path,
    tree: Option<&Path>,
    program: &Path,
    program_fd: RawFd,
) -> Vec<OsString> {
    let mut a = bwrap_base(cfg);
    a.extend(["--bind".into(), job_dir.into(), job_dir.into()]);
    if let Some(tree) = tree {
        a.extend(["--ro-bind".into(), tree.into(), tree.into()]);
    }
    a.extend([
        "--perms".into(),
        "0555".into(),
        "--ro-bind-data".into(),
        program_fd.to_string().into(),
        program.into(),
    ]);
    a.extend(["--chdir".into(), tree.unwrap_or(job_dir).into()]);
    a
}

/// The descriptor a recipe's command writes its result fields to.
pub(super) const RESULT_FD: RawFd = 3;

/// The `/dev/null` that keeps descriptor 3 taken. It is opened once and
/// never closed, so whatever number it was given stays taken too.
static RESULT_FD_NULL: OnceLock<Option<File>> = OnceLock::new();

static RESULT_FD_HELD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Makes `target` a descriptor this process holds on `null`, when it is
/// free. True when this process holds it afterward: `null` already is that
/// descriptor, or a close-on-exec duplicate of `null` was given that number.
/// The duplicate is asked for with one `fcntl` call that takes the lowest
/// free number from `target` up, so a descriptor another thread opened at
/// `target` in the meantime is never replaced: the call then returns a
/// higher number, which is closed again, and the answer is false.
pub(super) fn hold_fd(null: &File, target: RawFd) -> bool {
    let fd = std::os::fd::AsRawFd::as_raw_fd(null);
    if fd == target {
        return true;
    }
    // SAFETY: fcntl on a descriptor the caller holds; the result is a new
    // descriptor that nothing else owns.
    let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, target) };
    if dup == target {
        // Kept for the life of the process, on purpose.
        return true;
    }
    if dup >= 0 {
        // SAFETY: dup was just created and is owned only here.
        unsafe {
            libc::close(dup);
        }
    }
    false
}

/// Keeps descriptor 3 open in this process, on `/dev/null`, from the first
/// call that finds it free. The child's `pre_exec` puts the result pipe on
/// descriptor 3 with `dup2`, which would silently replace whatever the child
/// had there. The standard library keeps a close-on-exec pipe of its own in
/// the child to report a failed `exec`, and that pipe gets the lowest free
/// number. While 3 is taken in the parent it can never be that number.
///
/// The `/dev/null` is opened once and kept for the life of the process. If
/// that open is itself given number 3, it is the holder; otherwise
/// [`hold_fd`] duplicates it onto 3 when 3 is free.
///
/// If something else holds 3 at this moment, that also keeps the pipe off
/// it, and the next call tries again. What is left is a holder that closes
/// 3 between this call and the spawn: then a failed `exec` is reported as a
/// command that exited nonzero, and nothing else changes.
pub(super) fn hold_result_fd() {
    use std::sync::atomic::Ordering;
    if RESULT_FD_HELD.load(Ordering::SeqCst) {
        return;
    }
    let null = RESULT_FD_NULL.get_or_init(|| File::open("/dev/null").ok());
    if let Some(null) = null
        && hold_fd(null, RESULT_FD)
    {
        RESULT_FD_HELD.store(true, Ordering::SeqCst);
    }
}

/// True when this process holds descriptor 3 itself (see
/// [`hold_result_fd`]).
#[cfg(test)]
pub(super) fn result_fd_held() -> bool {
    RESULT_FD_HELD.load(std::sync::atomic::Ordering::SeqCst)
}

/// True for `bubblewrap X.Y...` at 0.5 or later, which has `--perms`.
pub(super) fn version_has_perms(version: &str) -> bool {
    let Some(v) = version.split_whitespace().nth(1) else {
        return false;
    };
    let mut parts = v.split('.').map(|p| p.parse::<u32>().ok());
    match (parts.next().flatten(), parts.next().flatten()) {
        (Some(major), Some(minor)) => (major, minor) >= (0, 5),
        _ => false,
    }
}

/// Whether a recipe may be started under the bwrap that answered
/// `--version` with `version` (`None` when it did not answer). A recipe's
/// program is mounted with `--perms`, which Terraform's sandbox never
/// needed. Without it bwrap would exit nonzero on the unknown option and the
/// run would look like the recipe's own command failing, so the launch is
/// refused `sandbox_unavailable` instead.
pub(super) fn require_perms(version: Option<&str>) -> Result<(), Failure> {
    match version {
        Some(v) if version_has_perms(v) => Ok(()),
        _ => Err(refuse("sandbox_unavailable")),
    }
}

/// Asks `bwrap` for its version and applies [`require_perms`]. Run for
/// every recipe launch that uses bwrap; Terraform's launches never call it.
pub(super) fn recipe_sandbox_supported(bwrap: &Path) -> Result<(), Failure> {
    let version = Command::new(bwrap)
        .arg("--version")
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
    require_perms(version.as_deref())
}

/// The most descriptor numbers [`cloexec_each`] will look at.
const SWEEP_CAP: RawFd = 65_536;

/// One past the highest descriptor number this process can have open now:
/// its open-file limit, or [`SWEEP_CAP`] when the limit is higher or cannot
/// be read.
pub(super) fn sweep_end() -> RawFd {
    // SAFETY: rlimit is plain data, and getrlimit only writes to it.
    let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
    // SAFETY: limit is valid for writing.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) };
    if rc != 0 {
        return SWEEP_CAP;
    }
    RawFd::try_from(limit.rlim_cur).map_or(SWEEP_CAP, |n| n.min(SWEEP_CAP))
}

/// Sets close-on-exec on every open descriptor numbered from `first` up to
/// but not including `end`, one `fcntl` pair each. Nothing is closed, so a
/// pipe the standard library still needs in the child keeps working. Only
/// async-signal-safe calls, no allocation.
pub(super) fn cloexec_each(first: RawFd, end: RawFd) {
    for fd in first..end {
        // SAFETY: fcntl with F_GETFD and F_SETFD only reads and sets a
        // descriptor's flags, and fails harmlessly on a number not open.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags != -1 && flags & libc::FD_CLOEXEC == 0 {
                libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
            }
        }
    }
}

/// Sets close-on-exec on every open descriptor numbered `first` or above.
/// On Linux one `close_range` system call does it for all of them (kernel
/// 5.11 or later); where that is refused, and on other systems,
/// [`cloexec_each`] walks the numbers below `end`. Only async-signal-safe
/// calls, no allocation: this runs between fork and exec.
pub(super) fn cloexec_from(first: RawFd, end: RawFd) {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: close_range with CLOSE_RANGE_CLOEXEC only sets a flag on
        // this process's own descriptors.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_close_range,
                first as libc::c_uint,
                libc::c_uint::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            )
        };
        if rc == 0 {
            return;
        }
    }
    cloexec_each(first, end);
}

/// Finishes one piece of the C library's lazy setup before this process
/// forks, on macOS, where only the tests start a recipe.
///
/// A recipe's command is started with a `pre_exec` step, so the standard
/// library forks and then execs where it would otherwise ask the system to
/// spawn. On macOS the forked child first runs the C library's own after-fork
/// handlers, and the notification library's handler looks up that library's
/// process-wide state through a run-once gate. If another thread was inside
/// that gate's first run at the moment of the fork, the child finds the gate
/// held by a thread it does not have and the C library kills it ("crashed on
/// child side of fork pre-exec"): the command dies by a signal before it has
/// run a line. In the test binary other tests' threads make that first call
/// (a time zone lookup or a name lookup is enough) while these tests fork.
///
/// Calling the library once here either does that first run or waits for the
/// thread that is doing it. Either way it is complete when the call returns,
/// and it never runs again in this process, so no later fork can meet it half
/// done. A deployed runner needs none of this: it runs on Linux, where the
/// sandbox is.
#[cfg(all(target_os = "macos", any(test, feature = "test-hooks")))]
pub(super) fn settle_before_fork() {
    unsafe extern "C" {
        fn notify_register_check(name: *const libc::c_char, out_token: *mut libc::c_int) -> u32;
        fn notify_cancel(token: libc::c_int) -> u32;
    }
    static SETTLED: std::sync::Once = std::sync::Once::new();
    SETTLED.call_once(|| {
        let mut token: libc::c_int = 0;
        // SAFETY: the name is a NUL-terminated constant and `token` is valid
        // for writing; a token that was handed out is given back at once.
        unsafe {
            if notify_register_check(c"org.example.shoephone.settle".as_ptr(), &mut token) == 0 {
                notify_cancel(token);
            }
        }
    });
}

#[cfg(not(all(target_os = "macos", any(test, feature = "test-hooks"))))]
pub(super) fn settle_before_fork() {}

/// The two descriptors a recipe's command is started with. Both must be
/// close-on-exec and numbered above [`RESULT_FD`].
#[derive(Debug, Clone, Copy)]
pub(super) struct RecipeFds {
    /// The verified program's bytes, which bwrap mounts.
    pub(super) program: RawFd,
    /// The write end of the result pipe.
    pub(super) result: RawFd,
}

/// The command that runs a recipe: `program args` under bwrap as the
/// recipe's user in a deployed build. The environment is exactly `env`.
/// Standard input is `/dev/null`, standard output and standard error are pipes
/// for the log, and `fds.result` becomes descriptor 3. The working directory
/// is `tree` when there is one (a source tree, read-only under bwrap), else
/// `job_dir`. Under bwrap,
/// `fds.program` is inherited too, for [`recipe_bwrap_args`]. Nothing else
/// is inherited: the child marks every other descriptor above 3
/// close-on-exec before it execs, including ones this process was started
/// with or that some library opened without the flag.
#[allow(clippy::too_many_arguments)]
pub(super) fn recipe_command(
    cfg: &RunnerConfig,
    launch: Launch,
    job_dir: &Path,
    tree: Option<&Path>,
    program: &Path,
    args: &[OsString],
    env: &[(String, String)],
    fds: RecipeFds,
) -> Command {
    hold_result_fd();
    settle_before_fork();
    let RecipeFds {
        program: program_fd,
        result: result_fd,
    } = fds;
    let bwrap_fd = launch.uses_bwrap().then_some(program_fd);
    let mut cmd = if launch.uses_bwrap() {
        let mut c = Command::new(&cfg.bwrap);
        c.args(recipe_bwrap_args_in(
            cfg, job_dir, tree, program, program_fd,
        ))
        .arg("--")
        .arg(program)
        .args(args);
        c
    } else {
        // Only the tests run without bwrap. Nothing makes the tree
        // read-only here.
        let mut c = Command::new(program);
        c.args(args).current_dir(tree.unwrap_or(job_dir));
        c
    };
    cmd.env_clear()
        .envs(env.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let owner = launch.owner();
    if let Some((uid, gid)) = owner {
        cmd.uid(uid).gid(gid);
    }
    // Worked out here, before the fork: the child may not call getrlimit.
    let sweep_end = sweep_end();
    // SAFETY: the closure calls only async-signal-safe functions (getuid
    // and friends, fcntl, dup2, the close_range system call) and does not
    // allocate.
    unsafe {
        cmd.pre_exec(move || {
            if let Some((uid, gid)) = owner {
                verify_dropped(uid, gid)?;
            }
            // Everything above the result descriptor closes at exec,
            // whoever opened it and however: this process's parent may have
            // handed it descriptors, and a library may open one, without
            // close-on-exec. The two descriptors meant for the child are
            // put in place after this.
            cloexec_from(RESULT_FD + 1, sweep_end);
            if let Some(fd) = bwrap_fd
                && libc::fcntl(fd, libc::F_SETFD, 0) == -1
            {
                return Err(io::Error::last_os_error());
            }
            // dup2 leaves the new descriptor without close-on-exec.
            if libc::dup2(result_fd, RESULT_FD) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    cmd
}

/// The command that runs `program args` for a job: under bwrap as
/// `terraform_user` in a deployed build. The environment is exactly `env`.
/// Only `plan_fd` is inherited, by clearing its FD_CLOEXEC in the child.
pub(super) fn command(
    cfg: &RunnerConfig,
    launch: Launch,
    job_dir: &Path,
    program: &Path,
    args: &[OsString],
    env: &[(String, String)],
    plan_fd: Option<RawFd>,
) -> Command {
    let bwrap_fd = plan_fd.filter(|_| launch.uses_bwrap());
    let mut cmd = if launch.uses_bwrap() {
        let mut c = Command::new(&cfg.bwrap);
        c.args(bwrap_args(cfg, job_dir, bwrap_fd))
            .arg("--")
            .arg(program)
            .args(args);
        c
    } else {
        let mut c = Command::new(program);
        c.args(args).current_dir(job_dir);
        c
    };
    cmd.env_clear()
        .envs(env.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let owner = launch.owner();
    if let Some((uid, gid)) = owner {
        cmd.uid(uid).gid(gid);
    }
    if owner.is_some() || bwrap_fd.is_some() {
        // SAFETY: the closure calls only async-signal-safe functions
        // (getuid and friends, fcntl) and does not allocate.
        unsafe {
            cmd.pre_exec(move || {
                if let Some((uid, gid)) = owner {
                    verify_dropped(uid, gid)?;
                }
                if let Some(fd) = bwrap_fd
                    && libc::fcntl(fd, libc::F_SETFD, 0) == -1
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    cmd
}

/// What [`run_streaming_with`] does with a command's output.
#[derive(Debug, Clone, Copy)]
pub(super) struct Streaming {
    /// Most bytes of standard output kept in memory for the caller.
    keep_stdout: usize,
    /// Most bytes of output written to the log; `None` for no limit.
    log_cap: Option<u64>,
    /// How many chunks the reader threads may have waiting for the loop
    /// that writes the log; `None` for no limit.
    queue: Option<usize>,
}

/// How many 64 KiB chunks may wait between a recipe's reader threads and
/// the log: 1 MiB. A reader that finds the queue full waits, so what a
/// recipe prints is held in the pipe, not in the runner's memory.
const RECIPE_QUEUE_CHUNKS: usize = 16;

impl Streaming {
    /// Terraform's: every byte goes to the log, up to 16 MiB of the `-json`
    /// stream is kept, and nothing bounds the queue. As it was before
    /// recipes existed.
    pub(super) const TERRAFORM: Streaming = Streaming {
        keep_stdout: MAX_STDOUT_BYTES,
        log_cap: None,
        queue: None,
    };

    /// A recipe's: at most `log_cap` bytes of output in the log, none of it
    /// kept in memory, and a bounded queue. A recipe's output has no known
    /// size, so nothing about it may grow without limit.
    pub(super) fn recipe(log_cap: u64) -> Streaming {
        Streaming {
            keep_stdout: 0,
            log_cap: Some(log_cap),
            queue: Some(RECIPE_QUEUE_CHUNKS),
        }
    }
}

/// One chunk from a reader thread: which stream, and the bytes, or `None`
/// at the stream's end.
type Chunk = (bool, Option<Vec<u8>>);

/// The sending end of the readers' queue: bounded for a recipe, not for
/// Terraform.
#[derive(Clone)]
enum ChunkSender {
    Unbounded(mpsc::Sender<Chunk>),
    Bounded(mpsc::SyncSender<Chunk>),
}

impl ChunkSender {
    fn send(&self, chunk: Chunk) -> bool {
        match self {
            ChunkSender::Unbounded(tx) => tx.send(chunk).is_ok(),
            ChunkSender::Bounded(tx) => tx.send(chunk).is_ok(),
        }
    }
}

/// Runs `cmd`, writing stdout and stderr to `log` as they arrive and
/// keeping at most 16 MiB of stdout. Past `timeout` the whole process
/// group is killed (bwrap's `--die-with-parent` takes the sandbox with it)
/// and the result is `terraform_timeout`. Terraform's entry point: every
/// byte is logged.
pub(super) fn run_streaming(
    cmd: Command,
    log: &mut File,
    timeout: Duration,
) -> Result<Output, Failure> {
    run_streaming_with(cmd, log, timeout, &Streaming::TERRAFORM)
}

/// [`run_streaming`] with its limits given. With a log limit, the bytes up
/// to it are written, then one line saying the output was cut, and the rest
/// is read and thrown away; the command is not stopped or slowed for it,
/// and the exit line is still written.
pub(super) fn run_streaming_with(
    mut cmd: Command,
    log: &mut File,
    timeout: Duration,
    limits: &Streaming,
) -> Result<Output, Failure> {
    let mut child = cmd.spawn().map_err(|_| refuse("terraform_unavailable"))?;
    let pid = child.id();
    let deadline = Instant::now() + timeout;
    let kill = |child: &mut std::process::Child, log: &mut File| {
        kill_group(pid);
        let _ = child.kill();
        let _ = child.wait();
        let _ = writeln!(log, "\n== killed: timeout");
        refuse("terraform_timeout")
    };
    let (tx, rx) = match limits.queue {
        None => {
            let (tx, rx) = mpsc::channel::<Chunk>();
            (ChunkSender::Unbounded(tx), rx)
        }
        Some(chunks) => {
            let (tx, rx) = mpsc::sync_channel::<Chunk>(chunks);
            (ChunkSender::Bounded(tx), rx)
        }
    };
    let pipes: [(bool, Option<Box<dyn Read + Send>>); 2] = [
        (true, child.stdout.take().map(|p| Box::new(p) as _)),
        (false, child.stderr.take().map(|p| Box::new(p) as _)),
    ];
    let mut open = 0;
    for (is_stdout, pipe) in pipes {
        let Some(mut pipe) = pipe else { continue };
        open += 1;
        let tx = tx.clone();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                match pipe.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if !tx.send((is_stdout, Some(buf[..n].to_vec()))) {
                            return;
                        }
                    }
                }
            }
            let _ = tx.send((is_stdout, None));
        });
    }
    drop(tx);
    let mut stdout = Vec::new();
    let mut truncated = false;
    let mut log_ok = true;
    // How many more bytes of output the log takes; `None` for no limit.
    let mut log_left = limits.log_cap;
    let mut log_cut = false;
    while open > 0 {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok((is_stdout, Some(chunk))) => {
                match &mut log_left {
                    None => log_ok = log_ok && log.write_all(&chunk).is_ok(),
                    Some(room) => {
                        let fits =
                            usize::try_from(*room).map_or(chunk.len(), |r| r.min(chunk.len()));
                        log_ok = log_ok && log.write_all(&chunk[..fits]).is_ok();
                        *room -= fits as u64;
                        if fits < chunk.len() && !log_cut {
                            log_cut = true;
                            let cap = limits.log_cap.unwrap_or(0);
                            log_ok = log_ok
                                && writeln!(
                                    log,
                                    "\n== output truncated: the log limit of {cap} bytes was reached; the rest was not kept"
                                )
                                .is_ok();
                        }
                    }
                }
                // Once one chunk is dropped, keep none after it, so the
                // kept text is a prefix of the stream with no gap.
                if is_stdout && !truncated {
                    if stdout.len() + chunk.len() <= limits.keep_stdout {
                        stdout.extend_from_slice(&chunk);
                    } else {
                        truncated = true;
                    }
                }
            }
            Ok((_, None)) => open -= 1,
            Err(RecvTimeoutError::Timeout) => return Err(kill(&mut child, log)),
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => return Err(kill(&mut child, log)),
        }
    };
    let code = status.code();
    let shown = code.map_or("signal".to_string(), |c| c.to_string());
    log_ok = log_ok && writeln!(log, "\n== exit {shown}").is_ok() && log.sync_all().is_ok();
    // Terraform has already run, so a log failure must not change the
    // result. It is reported without any of the text.
    if !log_ok {
        eprintln!("shoephone-runner: log_write_failed");
    }
    Ok(Output {
        code,
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        truncated,
    })
}
