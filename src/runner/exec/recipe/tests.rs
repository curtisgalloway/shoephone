// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! Recipe executor tests. They run `tests/fixtures/fake-recipe.sh` as the
//! recipe's program, with the sandbox replaced by direct execution through
//! the `cfg(test)`-only `TEST_LAUNCH` switch. What that leaves untested here
//! is listed in the M3 evidence file.

use super::*;
use crate::runner::config::RecipeConfig;
use crate::runner::exec::sandbox::{
    Launch, RESULT_FD, TEST_LAUNCH, cloexec_each, hold_fd, recipe_bwrap_args, require_perms,
    result_fd_held, unprivileged_ids, version_has_perms,
};
use crate::runner::exec::secret::Secret;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

const FAKE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/fake-recipe.sh");

/// Variables a POSIX shell adds to its own environment.
const SHELL_ADDED: [&str; 4] = ["PWD", "SHLVL", "_", "OLDPWD"];

/// A timeout no passing test comes near.
const LONG: Duration = Duration::from_secs(60);

struct Fx {
    root: tempfile::TempDir,
    cfg: RunnerConfig,
}

impl Fx {
    fn path(&self, rel: &str) -> PathBuf {
        self.root.path().join(rel)
    }

    fn job_dir(&self) -> PathBuf {
        self.path("job")
    }

    fn record(&self) -> String {
        fs::read_to_string(self.path("record")).unwrap_or_default()
    }

    /// The record file's lines that start with `prefix`, without it.
    fn recorded(&self, prefix: &str) -> Vec<String> {
        self.record()
            .lines()
            .filter_map(|l| l.strip_prefix(prefix))
            .map(str::to_string)
            .collect()
    }

    fn log(&self) -> String {
        fs::read_to_string(self.path("logs/example/7.log")).unwrap_or_default()
    }

    /// A recipe named `example` that runs the fixture in `mode`. `more` is
    /// further literal arguments; `tables` is further TOML.
    fn recipe(&self, mode: &str, more: &[&str], tables: &str) -> Recipe {
        self.recipe_at(FAKE, mode, more, tables)
    }

    fn recipe_at(&self, program: &str, mode: &str, more: &[&str], tables: &str) -> Recipe {
        let record = self.path("record").display().to_string();
        let args: Vec<String> = [record.as_str(), mode]
            .iter()
            .chain(more)
            .map(|a| format!("{a:?}"))
            .collect();
        let text = format!(
            "description = \"A test recipe\"\nprogram = {program:?}\nargs = [{}]\n\
             user = \"recipe-example\"\n{tables}",
            args.join(", ")
        );
        let raw: RecipeConfig = toml::from_str(&text).unwrap();
        Recipe::new("example", &raw).unwrap()
    }
}

/// A secret command that answers `abc` for the reference `short` and
/// `value-of-<reference>` for any other, logging each call.
fn fixture() -> Fx {
    let root = tempfile::tempdir().unwrap();
    let r = root.path().to_path_buf();
    for d in ["state", "job"] {
        fs::create_dir_all(r.join(d)).unwrap();
    }
    fs::write(
        r.join("secret.sh"),
        format!(
            "printf '%s\\n' \"$1\" >> '{calls}'\n/usr/bin/env > '{env}'\n\
             case \"$1\" in\n short) printf 'abc\\n' ;;\n *) printf 'value-of-%s\\n' \"$1\" ;;\nesac\n",
            calls = r.join("calls").display(),
            env = r.join("secret-env").display(),
        ),
    )
    .unwrap();
    let cfg = RunnerConfig {
        name: "runner-1".into(),
        daemon: "https://daemon.invalid".into(),
        key: r.join("state/runner.key"),
        state_dir: r.join("state"),
        log_dir: r.join("logs"),
        log_days: 30,
        terraform: "/nonexistent/terraform".into(),
        plugin_dir: r.join("plugins"),
        bwrap: "/usr/bin/bwrap".into(),
        git: "/usr/bin/git".into(),
        review_user: "shoephone-review".into(),
        terraform_user: "shoephone-terraform".into(),
        secret_command: vec!["/bin/sh".into(), r.join("secret.sh").display().to_string()],
        secret_env: Vec::new(),
        terraform_timeout_minutes: 60,
        max_running_recipes: 4,
        poll_seconds: 2,
        projects: BTreeMap::new(),
        recipes: BTreeMap::new(),
        approval: None,
        approvers: BTreeMap::new(),
    };
    Fx { root, cfg }
}

/// Runs this test thread's recipes directly, without bubblewrap.
fn no_sandbox() {
    TEST_LAUNCH.with(|c| c.set(Some(Launch::Direct)));
}

/// Runs `recipe` as job 7 with the digest it has now as the signed one.
fn run(fx: &Fx, recipe: &Recipe, timeout: Duration) -> Result<RecipeRun, Failure> {
    no_sandbox();
    let resolved = resolve_recipe(&fx.cfg, recipe).unwrap();
    let args = recipe.render(&[]).unwrap();
    let signed = recipe.definition_digest().unwrap();
    let dir = fx.job_dir();
    let job = RecipeJob { id: 7, dir: &dir };
    run_recipe_within(&fx.cfg, recipe, &job, &args, &signed, &resolved, timeout)
}

fn mode(p: &Path) -> u32 {
    fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777
}

fn fields(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn alive(pid: i32) -> bool {
    // SAFETY: signal 0 only asks whether the process exists.
    unsafe { libc::kill(pid, 0) == 0 }
}

const ID_AND_SNAPSHOT: &str = "[result]\nid = { pattern = \"[a-z0-9]{6}\" }\n\
                               snapshot = { pattern = \"[0-9a-f]{8}\" }\n";

// ---------------------------------------------------------------------
// Environment, arguments, descriptors

#[test]
fn the_command_sees_only_its_declared_environment() {
    let fx = fixture();
    let recipe = fx.recipe(
        "ok",
        &["--flag", "two words"],
        "[env]\nGREETING = { value = \"hello there\" }\n\
         RECIPE_TOKEN = { secret = \"ref/token\" }\nSECOND = { secret = \"ref/token\" }\n",
    );
    let run = run(&fx, &recipe, LONG).unwrap();
    assert!(run.success(), "{run:?}");

    let env: BTreeMap<String, String> = fx
        .recorded("env:")
        .iter()
        .map(|e| {
            let (k, v) = e.split_once('=').unwrap();
            (k.to_string(), v.to_string())
        })
        .filter(|(k, _)| !SHELL_ADDED.contains(&k.as_str()))
        .collect();
    assert_eq!(
        env,
        fields(&[
            ("GREETING", "hello there"),
            ("RECIPE_TOKEN", "value-of-ref/token"),
            ("SECOND", "value-of-ref/token"),
        ]),
        "no PATH, no HOME, nothing of the runner's own environment"
    );

    // The arguments arrive as rendered, one element each.
    let record = fx.path("record").display().to_string();
    assert_eq!(
        fx.recorded("arg:"),
        [record.as_str(), "ok", "--flag", "two words"]
    );
    // The working directory is the job directory.
    let cwd = PathBuf::from(&fx.recorded("cwd:")[0]);
    assert_eq!(
        cwd.canonicalize().unwrap(),
        fx.job_dir().canonicalize().unwrap()
    );

    // The secret command ran once for the one reference, with only PATH.
    assert_eq!(fs::read_to_string(fx.path("calls")).unwrap(), "ref/token\n");
    let secret_env = fs::read_to_string(fx.path("secret-env")).unwrap();
    let names: BTreeSet<&str> = secret_env
        .lines()
        .map(|l| l.split_once('=').unwrap().0)
        .filter(|n| !SHELL_ADDED.contains(n))
        .collect();
    assert_eq!(names, BTreeSet::from(["PATH"]));
}

#[test]
fn the_command_inherits_no_descriptor_but_the_standard_three_and_the_result() {
    let fx = fixture();
    // A descriptor in this process that would be inherited: no
    // close-on-exec, as one handed down by the runner's parent or opened by
    // a library can be. The command must not see it.
    let stray = inheritable_null(100);
    let run = run(&fx, &fx.recipe("ok", &[], ""), LONG).unwrap();
    assert!(run.success());
    let open: BTreeSet<i32> = fx
        .recorded("fd:")
        .iter()
        .map(|n| n.parse().unwrap())
        .collect();
    // `ls` itself opens the directory it lists, and on some systems its
    // working directory too; those take the next free numbers. Anything the
    // runner leaked would sit at 10 or above, where it keeps its own
    // descriptors for the job.
    let allowed = BTreeSet::from([0, 1, 2, RESULT_FD, RESULT_FD + 1, RESULT_FD + 2]);
    assert!(open.contains(&RESULT_FD), "{open:?}");
    assert!(
        !open.contains(&stray.as_raw_fd()),
        "the command inherited descriptor {} of the runner's: {open:?}",
        stray.as_raw_fd()
    );
    assert!(open.is_subset(&allowed), "{open:?}");
    // The runner's own copy was only flagged in the child, not here.
    assert!(!is_cloexec(stray.as_raw_fd()));
}

/// A descriptor on `/dev/null` numbered `min` or above, without
/// close-on-exec.
fn inheritable_null(min: i32) -> OwnedFd {
    let null = File::open("/dev/null").unwrap();
    // SAFETY: fcntl on a descriptor we hold; the result is owned only here.
    let fd = unsafe { libc::fcntl(null.as_raw_fd(), libc::F_DUPFD, min) };
    assert!(fd >= min);
    // SAFETY: fd was just created and is owned only here.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

fn is_cloexec(fd: i32) -> bool {
    // SAFETY: F_GETFD only reads the descriptor's flags.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    assert_ne!(flags, -1);
    flags & libc::FD_CLOEXEC == libc::FD_CLOEXEC
}

#[test]
fn the_descriptor_walk_flags_what_is_in_its_range_and_nothing_else() {
    // The walk is what runs where one system call cannot do it. Two
    // inheritable descriptors; only the first is in the range.
    let inside = inheritable_null(120);
    let outside = inheritable_null(inside.as_raw_fd() + 1);
    assert!(!is_cloexec(inside.as_raw_fd()) && !is_cloexec(outside.as_raw_fd()));
    cloexec_each(inside.as_raw_fd(), inside.as_raw_fd() + 1);
    assert!(is_cloexec(inside.as_raw_fd()));
    assert!(!is_cloexec(outside.as_raw_fd()));
    // A range with nothing open in it is passed over.
    let free = outside.as_raw_fd() + 1;
    drop(outside);
    cloexec_each(free - 1, free + 1);
}

#[test]
fn resolved_values_are_held_only_as_env_and_masks() {
    let fx = fixture();
    let recipe = fx.recipe(
        "ok",
        &[],
        "[env]\nPLAIN = { value = \"visible\" }\nRECIPE_TOKEN = { secret = \"ref/token\" }\n",
    );
    let resolved = resolve_recipe(&fx.cfg, &recipe).unwrap();
    assert!(resolved.tf_vars.is_empty() && resolved.backend.is_empty());
    let masks: Vec<&str> = resolved.masks.iter().map(Secret::expose).collect();
    assert_eq!(masks, ["value-of-ref/token"]);
    let debug = format!("{resolved:?}");
    assert!(
        !debug.contains("value-of") && !debug.contains("visible"),
        "{debug}"
    );
}

// ---------------------------------------------------------------------
// Result fields, end to end

#[test]
fn an_undeclared_name_and_a_value_failing_its_pattern_are_dropped() {
    let fx = fixture();
    let recipe = fx.recipe(
        "result",
        &["id=abc123", "other=zzz", "snapshot=NOT-HEX8"],
        ID_AND_SNAPSHOT,
    );
    let run = run(&fx, &recipe, LONG).unwrap();
    assert!(run.success());
    assert_eq!(run.result, fields(&[("id", "abc123")]));
    assert!(
        fx.log()
            .contains("== result: kept [\"id\"], dropped 2 lines"),
        "{}",
        fx.log()
    );
}

#[test]
fn a_value_containing_a_secret_is_dropped() {
    let fx = fixture();
    let recipe = fx.recipe(
        "leak",
        &[],
        "[env]\nRECIPE_TOKEN = { secret = \"ref/token\" }\nRECIPE_SHORT = { secret = \"short\" }\n\
         [result]\ntoken = { pattern = \".*\" }\nshort = { pattern = \".*\" }\n\
         safe = { pattern = \".*\" }\n",
    );
    let run = run(&fx, &recipe, LONG).unwrap();
    assert!(run.success());
    // `token` held the 18-character secret. A command that writes a
    // secret to its result descriptor gets no field at all, the harmless
    // ones included.
    assert!(run.result.is_empty(), "{:?}", run.result);
    assert!(
        fx.log().contains("== result: kept [], dropped 3 lines"),
        "{}",
        fx.log()
    );

    // The command also printed the secret on both streams. None of it is in
    // what the runner would report.
    let reported = format!("{run:?} {:?}", recipe_finish_result(&Ok(run.clone())));
    assert!(!reported.contains("value-of"), "{reported}");
    assert!(!reported.contains("the token is"), "{reported}");
}

#[test]
fn a_last_line_without_a_newline_is_read() {
    let fx = fixture();
    let run = run(
        &fx,
        &fx.recipe("partial", &["id=abc123"], ID_AND_SNAPSHOT),
        LONG,
    )
    .unwrap();
    assert_eq!(run.result, fields(&[("id", "abc123")]));
}

#[test]
fn too_much_on_the_result_descriptor_drops_every_field_and_blocks_nothing() {
    for bytes in ["20000", "2000000"] {
        let fx = fixture();
        let recipe = fx.recipe("flood", &[bytes], "[result]\nid = { pattern = \".*\" }\n");
        let started = Instant::now();
        let run = run(&fx, &recipe, LONG).unwrap();
        assert!(run.success(), "{bytes}: {run:?}");
        assert!(run.result.is_empty(), "{bytes}");
        assert!(started.elapsed() < Duration::from_secs(30), "{bytes}");
    }
}

#[test]
fn a_recipe_with_no_result_fields_reports_none() {
    let fx = fixture();
    let run = run(&fx, &fx.recipe("result", &["id=abc123"], ""), LONG).unwrap();
    assert!(run.success());
    assert!(run.result.is_empty());
}

#[test]
fn several_recipes_at_once_each_get_their_own_fields() {
    let fx = fixture();
    // Nothing is run first: the six threads make the log directories
    // between them (plan backlog B13).
    let handles: Vec<_> = (0..6u64)
        .map(|n| {
            let cfg = fx.cfg.clone();
            let root = fx.root.path().to_path_buf();
            std::thread::spawn(move || {
                no_sandbox();
                let dir = root.join(format!("job{n}"));
                fs::create_dir_all(&dir).unwrap();
                let line = format!("id=job00{n}");
                let fx = Fx {
                    root: tempfile::tempdir().unwrap(),
                    cfg,
                };
                let recipe = fx.recipe("result", &[&line], ID_AND_SNAPSHOT);
                let resolved = resolve_recipe(&fx.cfg, &recipe).unwrap();
                let args = recipe.render(&[]).unwrap();
                let signed = recipe.definition_digest().unwrap();
                let job = RecipeJob {
                    id: 100 + n,
                    dir: &dir,
                };
                run_recipe_within(&fx.cfg, &recipe, &job, &args, &signed, &resolved, LONG)
                    .unwrap()
                    .result
            })
        })
        .collect();
    for (n, h) in handles.into_iter().enumerate() {
        let want = format!("job00{n}");
        assert_eq!(h.join().unwrap(), fields(&[("id", want.as_str())]));
    }
}

// ---------------------------------------------------------------------
// The result filter

/// The checks the executor itself builds for a recipe that declares these
/// result fields, so the filter tests judge values the way a run does.
fn kinds(declared: &[(&str, &str)]) -> BTreeMap<String, Kind> {
    let mut text = String::from(
        "description = \"A test recipe\"\nprogram = \"/opt/example/tool\"\n\
         user = \"recipe-example\"\n[result]\n",
    );
    for (name, pattern) in declared {
        text.push_str(&format!("{name} = {{ pattern = '{pattern}' }}\n"));
    }
    let raw: RecipeConfig = toml::from_str(&text).unwrap();
    result_kinds(&Recipe::new("example", &raw).unwrap()).unwrap()
}

fn masked(secrets: &[&str]) -> Resolved {
    Resolved {
        masks: secrets.iter().map(|s| Secret(s.to_string())).collect(),
        ..Resolved::default()
    }
}

fn filtered(raw: &[u8], declared: &[(&str, &str)], secrets: &[&str]) -> BTreeMap<String, String> {
    filter_results(raw, &kinds(declared), &masked(secrets)).0
}

#[test]
fn the_filter_keeps_only_declared_names() {
    let declared = [("id", ".*")];
    assert_eq!(
        filtered(b"id=1\nID=2\nid2=3\n=4\n id=5\nnothing\n", &declared, &[]),
        fields(&[("id", "1")])
    );
    // With nothing declared, nothing is kept.
    assert!(filtered(b"id=1\n", &[], &[]).is_empty());
    // The value is everything after the first `=`.
    assert_eq!(
        filtered(b"id=a=b\n", &declared, &[]),
        fields(&[("id", "a=b")])
    );
    assert_eq!(filtered(b"id=\n", &declared, &[]), fields(&[("id", "")]));
}

#[test]
fn the_filter_drops_a_value_the_daemon_would_refuse() {
    // The daemon holds a reported value to `crate::text::readable` and
    // answers a finish that breaks it with 400, which would turn a run that
    // succeeded into an unknown outcome. Each of these passes the pattern
    // `.*` and the older control-character rule; the filter drops it here,
    // as it drops a value that fails its pattern, and keeps the rest.
    let declared = [("note", ".*"), ("id", ".*")];
    for bad in [
        "a\u{a0}b",
        "v\u{fe0f}",
        "a\u{3000}b",
        "a\u{2800}b",
        "a\u{ad}b",
        "a\u{34f}b",
    ] {
        let raw = format!("note={bad}\nid=abc123\n");
        let (kept, dropped) = filter_results(raw.as_bytes(), &kinds(&declared), &masked(&[]));
        assert_eq!(kept, fields(&[("id", "abc123")]), "{bad:?}");
        assert_eq!(dropped, 1, "{bad:?}");
        // Whatever the filter keeps, the daemon's rule accepts.
        assert!(kept.values().all(|v| readable(v, MAX_RESULT_VALUE_CHARS)));
    }
    // A letter outside ASCII is still a value a person can read.
    assert_eq!(
        filtered("note=caf\u{e9}\n".as_bytes(), &declared, &[]),
        fields(&[("note", "caf\u{e9}")])
    );
}

#[test]
fn the_filter_judges_the_whole_value_against_the_pattern() {
    // The pattern is written without anchors, as the design's example could
    // be. An unanchored search would accept all three bad values.
    let declared = [("snapshot", "[0-9a-f]{8}"), ("kind", "full|part")];
    assert_eq!(
        filtered(b"snapshot=deadbeef\n", &declared, &[]),
        fields(&[("snapshot", "deadbeef")])
    );
    for bad in [
        "snapshot=deadbeef; rm -rf /",
        "snapshot=xdeadbeef",
        "snapshot=deadbee",
        "kind=full-and-more",
        "kind=apart",
    ] {
        let raw = format!("{bad}\n");
        assert!(filtered(raw.as_bytes(), &declared, &[]).is_empty(), "{bad}");
    }
    assert_eq!(
        filtered(b"kind=part\n", &declared, &[]),
        fields(&[("kind", "part")])
    );
}

#[test]
fn the_filter_drops_a_value_containing_a_secret_of_eight_or_more() {
    let declared = [("a", ".*"), ("b", ".*"), ("c", ".*"), ("d", ".*")];
    let secrets = ["12345678", "short"];
    // Below 8 characters nothing is checked for, and a 7-character prefix
    // of a secret is not the secret.
    assert_eq!(
        filtered(b"c=short\nd=1234567\n", &declared, &secrets),
        fields(&[("c", "short"), ("d", "1234567")])
    );
    // The secret as a whole value, inside a longer value, in an undeclared
    // field, and on a line that is not a field at all: each drops every
    // field, the harmless ones too.
    for raw in [
        &b"a=12345678\nc=fine\n"[..],
        b"c=fine\nb=prefix-12345678-suffix\n",
        b"c=fine\nundeclared=12345678\n",
        b"c=fine\n12345678\n",
        b"c=fine\n\xff12345678\n",
    ] {
        assert!(filtered(raw, &declared, &secrets).is_empty(), "{raw:?}");
    }
}

#[test]
fn the_filter_finds_a_secret_that_has_several_lines() {
    let declared = [("a", ".*"), ("b", ".*"), ("c", ".*")];
    // A key file: three lines, the last one short.
    let secrets = ["-----BEGIN KEY-----\nc2VjcmV0LWJ5dGVz\r\nend"];
    // Written out whole, it spans three result lines. No single line holds
    // the secret, and every field is dropped.
    assert!(
        filtered(
            b"c=fine\na=-----BEGIN KEY-----\nc2VjcmV0LWJ5dGVz\r\nend\n",
            &declared,
            &secrets
        )
        .is_empty()
    );
    // One line of it in a value drops that value and no other.
    assert_eq!(
        filtered(b"a=c2VjcmV0LWJ5dGVz\nc=fine\n", &declared, &secrets),
        fields(&[("c", "fine")])
    );
    assert_eq!(
        filtered(b"b=x -----BEGIN KEY----- y\nc=fine\n", &declared, &secrets),
        fields(&[("c", "fine")])
    );
    // Its short line is below 8 characters and is not checked for.
    assert_eq!(
        filtered(b"a=end\n", &declared, &secrets),
        fields(&[("a", "end")])
    );
}

#[test]
fn the_filter_drops_control_and_direction_characters_and_long_values() {
    let declared = [("id", ".*")];
    for bad in [
        "id=a\rb",
        "id=a\tb",
        "id=a\u{1b}[31mb",
        "id=a\u{202e}b",
        "id=a\u{200b}b",
        "id=a\0b",
        "id=ok\r",
    ] {
        let raw = format!("{bad}\n");
        assert!(
            filtered(raw.as_bytes(), &declared, &[]).is_empty(),
            "{bad:?}"
        );
    }
    assert!(filtered(b"id=\xff\xfe\n", &declared, &[]).is_empty());
    let longest = format!("id={}\n", "a".repeat(MAX_RESULT_VALUE_CHARS));
    assert_eq!(filtered(longest.as_bytes(), &declared, &[]).len(), 1);
    let too_long = format!("id={}\n", "a".repeat(MAX_RESULT_VALUE_CHARS + 1));
    assert!(filtered(too_long.as_bytes(), &declared, &[]).is_empty());
}

#[test]
fn the_filter_drops_a_field_written_twice() {
    let declared = [("id", ".*"), ("other", ".*")];
    let (kept, dropped) = filter_results(
        b"id=first\nother=kept\nid=second\nid=third\n",
        &kinds(&declared),
        &masked(&[]),
    );
    assert_eq!(kept, fields(&[("other", "kept")]));
    assert_eq!(dropped, 3);
    // A bad first line does not let a second one through either.
    assert!(filtered(b"id=bad\x01\nid=good\n", &declared, &[]).is_empty());
}

#[test]
fn the_filter_drops_everything_past_its_limits() {
    let declared = [("id", ".*")];
    let pad = |total: usize| {
        let mut raw = b"id=1\n".to_vec();
        raw.resize(total, b'\n');
        raw
    };
    assert_eq!(filtered(&pad(MAX_RESULT_BYTES), &declared, &[]).len(), 1);
    assert!(filtered(&pad(MAX_RESULT_BYTES + 1), &declared, &[]).is_empty());

    let lines = |n: usize| {
        let mut raw = b"id=1\n".to_vec();
        for i in 1..n {
            raw.extend_from_slice(format!("x{i}=1\n").as_bytes());
        }
        raw
    };
    assert_eq!(filtered(&lines(MAX_RESULT_LINES), &declared, &[]).len(), 1);
    assert!(filtered(&lines(MAX_RESULT_LINES + 1), &declared, &[]).is_empty());
}

// ---------------------------------------------------------------------
// Output, the log, the exit status

#[test]
fn nothing_printed_reaches_the_reported_value_and_all_of_it_reaches_the_log() {
    let mut fx = fixture();
    fx.cfg.log_dir = fx.path("fresh-logs");
    let run = run(
        &fx,
        &fx.recipe("result", &["id=abc123"], ID_AND_SNAPSHOT),
        LONG,
    )
    .unwrap();
    assert!(run.success());

    let finish = recipe_finish_result(&Ok(run.clone()));
    assert_eq!(finish, ("ran", None));
    let reported = format!("{run:?} {finish:?}");
    assert!(!reported.contains("marker"), "{reported}");
    assert_eq!(run.result, fields(&[("id", "abc123")]));

    let log = fx.path("fresh-logs/example/7.log");
    assert_eq!(mode(&log), 0o600);
    assert_eq!(mode(&fx.path("fresh-logs/example")), 0o700);
    assert_eq!(mode(&fx.path("fresh-logs")), 0o700);
    let text = fs::read_to_string(&log).unwrap();
    for want in [
        "== recipe example ",
        "stdout-marker-result",
        "stderr-marker-result",
        "== exit 0",
    ] {
        assert!(text.contains(want), "{want} missing from\n{text}");
    }

    // A planted symlink at the log path is refused before anything runs.
    fs::remove_file(fx.path("record")).unwrap();
    fs::write(fx.path("target"), b"keep").unwrap();
    std::os::unix::fs::symlink(fx.path("target"), fx.path("fresh-logs/example/8.log")).unwrap();
    let recipe = fx.recipe("ok", &[], "");
    let resolved = resolve_recipe(&fx.cfg, &recipe).unwrap();
    let dir = fx.job_dir();
    let err = run_recipe(
        &fx.cfg,
        &recipe,
        &RecipeJob { id: 8, dir: &dir },
        &recipe.render(&[]).unwrap(),
        &recipe.definition_digest().unwrap(),
        &resolved,
    )
    .unwrap_err();
    assert_eq!(err.category, "log_unavailable");
    assert_eq!(fs::read(fx.path("target")).unwrap(), b"keep");
    assert_eq!(fx.record(), "");
}

#[test]
fn a_nonzero_exit_is_reported_with_its_status_and_no_fields() {
    let fx = fixture();
    let run = run(&fx, &fx.recipe("fail", &["7"], ID_AND_SNAPSHOT), LONG).unwrap();
    assert_eq!(run.exit_status, Some(7));
    assert!(!run.timed_out && !run.success());
    // The command wrote `id=abc123` before it failed.
    assert!(run.result.is_empty());
    let (result, failure) = recipe_finish_result(&Ok(run));
    assert_eq!(result, "recipe_failed");
    let failure = failure.unwrap();
    assert_eq!(failure.category, "exit_status");
    assert_eq!(failure.detail.as_deref(), Some("7"));
    assert!(failure.addresses.is_empty());
    assert!(fx.log().contains("== exit 7"));
}

#[test]
fn finish_results_cover_every_ending() {
    let ended = |exit_status, timed_out| RecipeRun {
        exit_status,
        timed_out,
        duration: Duration::from_secs(1),
        result: BTreeMap::new(),
    };
    let category = |outcome: Result<RecipeRun, Failure>| {
        let (result, failure) = recipe_finish_result(&outcome);
        (result, failure.map(|f| f.category))
    };
    assert_eq!(category(Ok(ended(Some(0), false))), ("ran", None));
    assert_eq!(
        category(Ok(ended(None, true))),
        ("recipe_failed", Some("timeout".into()))
    );
    assert_eq!(
        category(Ok(ended(None, false))),
        ("recipe_failed", Some("signal".into()))
    );
    assert_eq!(
        category(Err(refuse("recipe_changed"))),
        ("recipe_failed", Some("recipe_changed".into()))
    );
}

#[test]
fn a_command_that_outlives_its_timeout_is_killed_with_its_children() {
    let fx = fixture();
    let started = Instant::now();
    let run = run(
        &fx,
        &fx.recipe("hang", &[], ID_AND_SNAPSHOT),
        Duration::from_millis(1500),
    )
    .unwrap();
    assert!(started.elapsed() < Duration::from_secs(20));
    assert!(run.timed_out);
    assert_eq!(run.exit_status, None);
    assert!(run.result.is_empty());
    assert_eq!(
        recipe_finish_result(&Ok(run)).1.unwrap().category,
        "timeout"
    );
    assert!(fx.log().contains("killed: timeout"), "{}", fx.log());

    let pid = |prefix: &str| -> i32 { fx.recorded(prefix)[0].parse().unwrap() };
    let (shell, child) = (pid("pid:"), pid("child:"));
    assert_ne!(shell, child);
    let deadline = Instant::now() + Duration::from_secs(10);
    while (alive(shell) || alive(child)) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!alive(shell), "the command survived its timeout");
    assert!(!alive(child), "the command's child survived its timeout");
}

#[test]
fn one_runs_timeout_does_not_end_a_run_beside_it() {
    // The timeout kills the process group of the command that outlived it,
    // and only that one. Two commands that never end by themselves run on
    // two threads, as the runner's workers do; the second is started once
    // the first has recorded that it is running. The first is given 3 s
    // and the second 800 ms. If the second's kill reached the first, the
    // first would end well before its own 3 s.
    let fx = fixture();
    let other = Fx {
        root: tempfile::tempdir().unwrap(),
        cfg: fx.cfg.clone(),
    };
    let running = other.path("record");
    let longer = std::thread::spawn(move || {
        no_sandbox();
        let dir = other.path("job");
        fs::create_dir_all(&dir).unwrap();
        let recipe = other.recipe("hang", &[], ID_AND_SNAPSHOT);
        let resolved = resolve_recipe(&other.cfg, &recipe).unwrap();
        let args = recipe.render(&[]).unwrap();
        let signed = recipe.definition_digest().unwrap();
        let job = RecipeJob { id: 201, dir: &dir };
        let timeout = Duration::from_secs(3);
        run_recipe_within(
            &other.cfg, &recipe, &job, &args, &signed, &resolved, timeout,
        )
        .unwrap()
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    while !fs::read_to_string(&running).is_ok_and(|r| r.contains("pid:")) {
        assert!(Instant::now() < deadline, "the first command never started");
        std::thread::sleep(Duration::from_millis(10));
    }
    let shorter = run(
        &fx,
        &fx.recipe("hang", &[], ID_AND_SNAPSHOT),
        Duration::from_millis(800),
    )
    .unwrap();
    assert!(shorter.timed_out);
    assert!(
        shorter.duration < Duration::from_millis(2500),
        "{shorter:?}"
    );
    let longer = longer.join().unwrap();
    assert!(longer.timed_out, "{longer:?}");
    assert!(
        longer.duration >= Duration::from_secs(3),
        "it ran its own time out: {longer:?}"
    );
}

// ---------------------------------------------------------------------
// The program that runs is the program that was hashed

/// A copy of the fixture in the test's own directory, so it can be changed.
fn own_program(fx: &Fx) -> String {
    let path = fx.path("tool");
    fs::copy(FAKE, &path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path.display().to_string()
}

#[test]
fn a_changed_program_or_definition_runs_nothing() {
    let fx = fixture();
    let program = own_program(&fx);
    let recipe = fx.recipe_at(&program, "ok", &[], "");
    let signed = recipe.definition_digest().unwrap();
    no_sandbox();
    let resolved = resolve_recipe(&fx.cfg, &recipe).unwrap();
    let dir = fx.job_dir();
    let job = RecipeJob { id: 7, dir: &dir };
    let go = |recipe: &Recipe| {
        run_recipe(
            &fx.cfg,
            recipe,
            &job,
            &recipe.render(&[]).unwrap(),
            &signed,
            &resolved,
        )
    };

    // The program's contents changed after the approver signed.
    let original = fs::read(&program).unwrap();
    let mut edited = original.clone();
    edited.extend_from_slice(b"\n# one more line\n");
    fs::write(&program, &edited).unwrap();
    assert_eq!(go(&recipe).unwrap_err().category, "recipe_changed");

    // The definition changed: the same program, another timeout.
    fs::write(&program, &original).unwrap();
    let other = fx.recipe_at(&program, "ok", &[], "timeout_minutes = 3\n");
    assert_eq!(go(&other).unwrap_err().category, "recipe_changed");

    // The program is gone.
    fs::remove_file(&program).unwrap();
    assert_eq!(
        go(&recipe).unwrap_err().category,
        "recipe_program_unreadable"
    );

    assert_eq!(fx.record(), "", "nothing ran");
    assert!(!fx.path("logs").exists(), "and nothing was logged");
    let (result, failure) = recipe_finish_result(&go(&recipe));
    assert_eq!(result, "recipe_failed");
    assert_eq!(failure.unwrap().category, "recipe_program_unreadable");

    // Restored, the signed recipe runs.
    fs::write(&program, &original).unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(go(&recipe).unwrap().success());
}

#[test]
fn the_staged_copy_keeps_the_hashed_bytes_whatever_happens_to_the_file() {
    let fx = fixture();
    let program = own_program(&fx);
    let recipe = fx.recipe_at(&program, "ok", &[], "");
    let original = fs::read(&program).unwrap();
    let dir = fx.job_dir();
    let job = RecipeJob { id: 7, dir: &dir };

    let read_back = |copy: &mut File| {
        let mut bytes = Vec::new();
        copy.seek(SeekFrom::Start(0)).unwrap();
        copy.read_to_end(&mut bytes).unwrap();
        bytes
    };
    let (mut copy, sha) = stage_program(&fx.cfg, &recipe, &job).unwrap();
    assert_eq!(sha, hex(&Sha256::digest(&original)));
    assert_eq!(
        recipe.definition_digest_for(&sha),
        recipe.definition_digest().unwrap()
    );

    // Rewritten in place, then replaced by another file under the name.
    fs::write(&program, b"#!/bin/sh\nexit 9\n").unwrap();
    assert_eq!(read_back(&mut copy), original);
    fs::write(fx.path("tool.new"), b"#!/bin/sh\nexit 8\n").unwrap();
    fs::rename(fx.path("tool.new"), &program).unwrap();
    assert_eq!(read_back(&mut copy), original);

    // The copy has no name: the state directory holds nothing afterward.
    assert_eq!(fs::read_dir(fx.path("state")).unwrap().count(), 0);
}

#[test]
fn the_bypass_runs_the_staged_copy_and_removes_it() {
    let fx = fixture();
    let run = run(&fx, &fx.recipe("ok", &[], ""), LONG).unwrap();
    assert!(run.success());
    let started_as = PathBuf::from(&fx.recorded("self:")[0]);
    assert_eq!(started_as, fx.job_dir().join(DIRECT_PROGRAM));
    assert!(!started_as.exists());
}

#[test]
fn a_program_that_cannot_start_is_refused_as_unavailable() {
    let fx = fixture();
    let program = fx.path("tool");
    fs::write(&program, b"#!/nonexistent/interpreter\n").unwrap();
    let recipe = fx.recipe_at(&program.display().to_string(), "ok", &[], "");
    let err = run(&fx, &recipe, LONG).unwrap_err();
    assert_eq!(err.category, "recipe_unavailable");
    assert!(!fx.job_dir().join(DIRECT_PROGRAM).exists());
}

#[test]
fn a_missing_job_directory_is_refused() {
    let fx = fixture();
    let recipe = fx.recipe("ok", &[], "");
    no_sandbox();
    let resolved = resolve_recipe(&fx.cfg, &recipe).unwrap();
    let signed = recipe.definition_digest().unwrap();
    for dir in [fx.path("no-such-job"), PathBuf::from("relative/job")] {
        let job = RecipeJob { id: 7, dir: &dir };
        let err = run_recipe(&fx.cfg, &recipe, &job, &[], &signed, &resolved).unwrap_err();
        assert_eq!(err.category, "path_refused");
    }
    assert_eq!(fx.record(), "");
}

// ---------------------------------------------------------------------
// The sandbox

#[test]
fn the_user_lookup_refuses_uid_zero_and_unknown_users() {
    // `root` is the one name every system resolves to uid 0. Loading a
    // recipe already refuses that name, so this checks the lookup that
    // `launch_recipe` makes, called on its own: the rule is about the id,
    // and any other name for it ends here too. No test here runs
    // `launch_recipe` far enough to make the call itself.
    assert_eq!(
        unprivileged_ids("root").unwrap_err().category,
        "recipe_user_root"
    );
    assert_eq!(
        unprivileged_ids("no-such-user-for-this-test")
            .unwrap_err()
            .category,
        "recipe_user_unknown"
    );
}

#[test]
fn a_recipe_refuses_without_root_outside_test_mode() {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let fx = fixture();
    let recipe = fx.recipe("ok", &[], "");
    let dir = fx.job_dir();
    let job = RecipeJob { id: 7, dir: &dir };
    let signed = recipe.definition_digest().unwrap();
    let err = run_recipe(&fx.cfg, &recipe, &job, &[], &signed, &Resolved::default()).unwrap_err();
    assert_eq!(err.category, "sandbox_unavailable");
    assert_eq!(
        recipe_owner(&recipe).unwrap_err().category,
        "sandbox_unavailable"
    );
    assert_eq!(fx.record(), "");
    no_sandbox();
    assert_eq!(recipe_owner(&recipe).unwrap(), None);
}

#[test]
fn recipe_bwrap_args_expose_only_the_job_dir_and_the_verified_program() {
    let fx = fixture();
    let dir = fx.job_dir();
    let program = Path::new("/opt/example/tool");
    let args: Vec<String> = recipe_bwrap_args(&fx.cfg, &dir, program, 11)
        .into_iter()
        .map(|a| a.into_string().unwrap())
        .collect();
    let has = |seq: &[&str]| args.windows(seq.len()).any(|w| w == seq);
    for flag in [
        "--die-with-parent",
        "--unshare-all",
        "--share-net",
        "--new-session",
    ] {
        assert!(has(&[flag]), "{flag}");
    }
    assert!(has(&["--cap-drop", "ALL"]));
    let job_s = dir.display().to_string();
    for seq in [
        &["--proc", "/proc"][..],
        &["--dev", "/dev"],
        &["--tmpfs", "/tmp"],
        &["--ro-bind", "/usr", "/usr"],
        &["--bind", &job_s, &job_s],
        &["--chdir", &job_s],
        &[
            "--perms",
            "0555",
            "--ro-bind-data",
            "11",
            "/opt/example/tool",
        ],
    ] {
        assert!(has(seq), "{seq:?} in {args:?}");
    }
    assert_eq!(args.iter().filter(|a| *a == "--bind").count(), 1);
    assert_eq!(args.iter().filter(|a| *a == "--ro-bind-data").count(), 1);
    let tmp = args.iter().position(|a| a == "--tmpfs").unwrap();
    let bind = args.iter().position(|a| a == "--bind").unwrap();
    assert!(tmp < bind, "a job dir under /tmp must survive the tmpfs");
    // Nothing of Terraform's, and nothing of the runner's own.
    for hidden in [
        &fx.cfg.terraform,
        &fx.cfg.plugin_dir,
        &fx.cfg.state_dir,
        &fx.cfg.log_dir,
        &fx.cfg.key,
    ] {
        let h = hidden.display().to_string();
        assert!(args.iter().all(|a| !a.starts_with(&h)), "{h} is bound");
    }
    assert!(
        args.iter().all(|a| a != "--setenv"),
        "values on the bwrap command line are readable by every local user"
    );
}

#[test]
fn descriptors_for_the_child_are_close_on_exec_and_clear_of_the_result() {
    let (_reader, writer) = io::pipe().unwrap();
    let dup = fd_clear_of_result(writer.as_fd()).unwrap();
    assert!(dup.as_raw_fd() >= 10);
    // SAFETY: F_GETFD on a descriptor we own.
    let flags = unsafe { libc::fcntl(dup.as_raw_fd(), libc::F_GETFD) };
    assert_eq!(flags & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
}

/// A close-on-exec descriptor on `/dev/null` numbered `min` or above.
fn null_at_or_above(min: i32) -> OwnedFd {
    let null = File::open("/dev/null").unwrap();
    // SAFETY: fcntl on a descriptor we hold; the result is owned only here.
    let fd = unsafe { libc::fcntl(null.as_raw_fd(), libc::F_DUPFD_CLOEXEC, min) };
    assert!(fd >= min);
    // SAFETY: fd was just created and is owned only here.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

fn is_open(fd: i32) -> bool {
    // SAFETY: F_GETFD only reads the descriptor's flags.
    unsafe { libc::fcntl(fd, libc::F_GETFD) != -1 }
}

#[test]
fn hold_fd_takes_a_free_number_and_never_replaces_an_open_one() {
    // The numbers used here are far above anything another test's thread is
    // given, since a new descriptor always gets the lowest free number.

    // The case the first version missed: the `/dev/null` that was opened
    // is itself the target number. It is the holder, and it stays open.
    let null = File::from(null_at_or_above(180));
    let own = null.as_raw_fd();
    assert!(hold_fd(&null, own));
    assert!(is_open(own));

    // A free target: a duplicate is put on it, close-on-exec.
    let target = {
        let probe = null_at_or_above(200);
        probe.as_raw_fd()
        // `probe` closes here, so its number is free again.
    };
    assert!(!is_open(target));
    assert!(hold_fd(&null, target));
    assert!(is_open(target));
    // SAFETY: F_GETFD on a descriptor this test now owns.
    let flags = unsafe { libc::fcntl(target, libc::F_GETFD) };
    assert_eq!(flags & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
    // SAFETY: the duplicate `hold_fd` made is owned by this test.
    drop(unsafe { OwnedFd::from_raw_fd(target) });

    // A target something else holds: it is left as it is. The holder here
    // is the write end of a pipe, which must still be that pipe afterward.
    let (mut reader, writer) = io::pipe().unwrap();
    // SAFETY: fcntl on a descriptor we hold; the result is owned only here.
    let taken = unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 220) };
    assert!(taken >= 220);
    // SAFETY: taken was just created and is owned only here.
    let mut taken_end = File::from(unsafe { OwnedFd::from_raw_fd(taken) });
    drop(writer);
    assert!(!hold_fd(&null, taken));
    taken_end.write_all(b"still the pipe").unwrap();
    drop(taken_end);
    let mut got = String::new();
    reader.read_to_string(&mut got).unwrap();
    assert_eq!(got, "still the pipe");
    // And the number just above it was not left open by the attempt.
    assert!(!is_open(taken + 1));
}

#[test]
fn descriptor_three_is_taken_in_this_process_after_a_recipe_ran() {
    let fx = fixture();
    run(&fx, &fx.recipe("ok", &[], ""), LONG).unwrap();
    // Either the runner holds it, or something else did when it looked.
    // In both cases the standard library's pipe was kept off it. Once the
    // runner holds it, it holds it for good, on `/dev/null`, close-on-exec.
    if result_fd_held() {
        assert!(is_open(RESULT_FD));
        // SAFETY: F_GETFD only reads the descriptor's flags.
        let flags = unsafe { libc::fcntl(RESULT_FD, libc::F_GETFD) };
        assert_eq!(flags & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
        // The command still got its own descriptor 3: the result pipe.
        let run = run(
            &fx,
            &fx.recipe("result", &["id=abc123"], ID_AND_SNAPSHOT),
            LONG,
        )
        .unwrap();
        assert_eq!(run.result, fields(&[("id", "abc123")]));
    }
}

#[test]
fn a_bwrap_without_perms_refuses_the_recipe_before_anything_runs() {
    // The decision, for each answer `bwrap --version` can give.
    for old in [
        "bubblewrap 0.4.1",
        "bubblewrap 0.3.0\n",
        "bubblewrap",
        "",
        "0.8.0",
    ] {
        assert!(!version_has_perms(old), "{old:?}");
        let err = require_perms(Some(old)).unwrap_err();
        assert_eq!(err.category, "sandbox_unavailable", "{old:?}");
    }
    for new in [
        "bubblewrap 0.5.0",
        "bubblewrap 0.8.0\n",
        "bubblewrap 0.11.0",
        "bubblewrap 1.0",
    ] {
        assert!(version_has_perms(new), "{new:?}");
        require_perms(Some(new)).unwrap();
    }
    assert_eq!(
        require_perms(None).unwrap_err().category,
        "sandbox_unavailable"
    );

    // Through a run: a launch that uses bwrap, and a bwrap that gives no
    // answer. Nothing is staged, logged or started.
    let mut fx = fixture();
    fx.cfg.bwrap = fx.path("no-such-bwrap");
    let recipe = fx.recipe("ok", &[], "");
    no_sandbox();
    let resolved = resolve_recipe(&fx.cfg, &recipe).unwrap();
    let signed = recipe.definition_digest().unwrap();
    TEST_LAUNCH.with(|c| c.set(Some(Launch::BwrapAsSelf)));
    let dir = fx.job_dir();
    let job = RecipeJob { id: 7, dir: &dir };
    let err = run_recipe(
        &fx.cfg,
        &recipe,
        &job,
        &recipe.render(&[]).unwrap(),
        &signed,
        &resolved,
    )
    .unwrap_err();
    assert_eq!(err.category, "sandbox_unavailable");
    assert_eq!(fx.record(), "");
    assert!(!fx.path("logs").exists());
}

// ---------------------------------------------------------------------
// Pinned context

#[test]
fn a_recipe_context_change_between_submit_and_claim_is_refused() {
    let mut fx = fixture();
    let program = own_program(&fx);
    let recipe = fx.recipe_at(&program, "ok", &[], "");
    fs::write(fx.path("bwrap"), b"sandbox v1").unwrap();
    fx.cfg.bwrap = fx.path("bwrap");
    // A launch that uses bwrap, so its file is part of the context.
    TEST_LAUNCH.with(|c| c.set(Some(Launch::BwrapAsSelf)));
    let at_submit = recipe_context_digest(&fx.cfg, &recipe).unwrap();
    assert_eq!(at_submit.len(), 64);
    check_recipe_context(&fx.cfg, &recipe, &at_submit).unwrap();

    let refused = |fx: &Fx, recipe: &Recipe| {
        let err = check_recipe_context(&fx.cfg, recipe, &at_submit).unwrap_err();
        assert_eq!(err.category, "context_changed");
        assert_eq!(err.detail, None);
    };

    // The sandbox program's contents, then its path.
    fs::write(fx.path("bwrap"), b"sandbox v2").unwrap();
    refused(&fx, &recipe);
    fs::write(fx.path("bwrap"), b"sandbox v1").unwrap();
    check_recipe_context(&fx.cfg, &recipe, &at_submit).unwrap();
    fs::copy(fx.path("bwrap"), fx.path("bwrap2")).unwrap();
    fx.cfg.bwrap = fx.path("bwrap2");
    refused(&fx, &recipe);
    fx.cfg.bwrap = fx.path("bwrap");

    // The recipe's program, then its definition.
    let original = fs::read(&program).unwrap();
    fs::write(&program, b"#!/bin/sh\nexit 0\n").unwrap();
    refused(&fx, &recipe);
    fs::write(&program, &original).unwrap();
    check_recipe_context(&fx.cfg, &recipe, &at_submit).unwrap();
    refused(
        &fx,
        &fx.recipe_at(&program, "ok", &[], "timeout_minutes = 3\n"),
    );

    // An unreadable sandbox program is its own refusal.
    fs::remove_file(fx.path("bwrap")).unwrap();
    let err = check_recipe_context(&fx.cfg, &recipe, &at_submit).unwrap_err();
    assert_eq!(err.category, "context_unavailable");

    // Without bwrap (the tests' bypass) its file is not read at all.
    no_sandbox();
    let direct = recipe_context_digest(&fx.cfg, &recipe).unwrap();
    assert_ne!(direct, at_submit);
    check_recipe_context(&fx.cfg, &recipe, &direct).unwrap();
}

// ---------------------------------------------------------------------
// The real sandbox (Linux with bubblewrap only)

/// This cannot run on the macOS development host. Run it on a Linux host
/// with bubblewrap before deployment:
/// `cargo test bwrap_runs_a_recipe_from_the_verified_bytes -- --ignored`.
/// It is the only test here that passes the result descriptor and the
/// verified program through bwrap itself.
#[test]
#[ignore = "needs Linux with bubblewrap at /usr/bin/bwrap"]
fn bwrap_runs_a_recipe_from_the_verified_bytes() {
    let fx = fixture();
    TEST_LAUNCH.with(|c| c.set(Some(Launch::BwrapAsSelf)));
    let dir = fx.job_dir();
    // Only the job directory is writable in the sandbox, so the record and
    // the program's own copy live there.
    let program = dir.join("tool");
    fs::copy(FAKE, &program).unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
    let record = dir.join("record").display().to_string();
    let text = format!(
        "description = \"A test recipe\"\nprogram = {:?}\n\
         args = [{record:?}, \"result\", \"id=abc123\", \"other=zzz\"]\n\
         user = \"recipe-example\"\n[env]\nGREETING = {{ value = \"hello\" }}\n{ID_AND_SNAPSHOT}",
        program.display().to_string()
    );
    let recipe = Recipe::new("example", &toml::from_str::<RecipeConfig>(&text).unwrap()).unwrap();
    let resolved = resolve_recipe(&fx.cfg, &recipe).unwrap();
    let signed = recipe.definition_digest().unwrap();
    let job = RecipeJob { id: 7, dir: &dir };
    let run = run_recipe_within(
        &fx.cfg,
        &recipe,
        &job,
        &recipe.render(&[]).unwrap(),
        &signed,
        &resolved,
        LONG,
    )
    .unwrap();
    assert!(run.success(), "{run:?}\n{}", fx.log());
    assert_eq!(run.result, fields(&[("id", "abc123")]));
    let recorded = fs::read_to_string(dir.join("record")).unwrap();
    let env: BTreeSet<&str> = recorded
        .lines()
        .filter_map(|l| l.strip_prefix("env:"))
        .map(|e| e.split_once('=').unwrap().0)
        .filter(|n| !SHELL_ADDED.contains(n))
        .collect();
    assert_eq!(env, BTreeSet::from(["GREETING"]));
    for hidden in [&fx.cfg.state_dir, &fx.cfg.log_dir] {
        assert!(!recorded.contains(&hidden.display().to_string()));
    }
}

// ---------------------------------------------------------------------
// The log limit

/// Runs `recipe` as job 7 with `log_cap` bytes of output allowed in the log.
fn run_capped(fx: &Fx, recipe: &Recipe, log_cap: u64) -> RecipeRun {
    no_sandbox();
    let resolved = resolve_recipe(&fx.cfg, recipe).unwrap();
    let args = recipe.render(&[]).unwrap();
    let signed = recipe.definition_digest().unwrap();
    let dir = fx.job_dir();
    let job = RecipeJob { id: 7, dir: &dir };
    run_recipe_capped(
        &fx.cfg, recipe, &job, &args, &signed, &resolved, LONG, log_cap,
    )
    .unwrap()
}

#[test]
fn a_recipes_log_stops_at_its_limit_and_says_so() {
    let fx = fixture();
    // 300,000 bytes on each stream against a limit of 100,000.
    let recipe = fx.recipe(
        "chatter",
        &["300000"],
        "[result]\nid = { pattern = \".*\" }\n",
    );
    let started = Instant::now();
    let run = run_capped(&fx, &recipe, 100_000);
    // The command was neither stopped nor held up, and its field arrives.
    assert!(run.success(), "{run:?}");
    assert_eq!(run.result, fields(&[("id", "abc123")]));
    assert!(started.elapsed() < Duration::from_secs(30));

    let log = fx.log();
    let output = log.bytes().filter(|b| *b == b'o' || *b == b'e').count();
    let marker =
        "== output truncated: the log limit of 100000 bytes was reached; the rest was not kept";
    assert_eq!(
        log.matches(marker).count(),
        1,
        "one marker, not one per chunk"
    );
    // Everything in the log besides the command's output is the lines the
    // runner writes itself, a few hundred bytes.
    assert!(log.len() < 100_000 + 2_000, "{}", log.len());
    assert!(output <= 100_000 + 300, "{output}");
    assert!(output >= 90_000, "the part that fits is kept: {output}");
    // The exit line and the result note still follow the marker.
    let after = &log[log.find(marker).unwrap()..];
    assert!(after.contains("== exit 0"), "{after}");
    assert!(after.contains("== result: kept [\"id\"]"), "{after}");
}

#[test]
fn a_recipe_under_its_limit_is_logged_whole() {
    let fx = fixture();
    let recipe = fx.recipe("chatter", &["5000"], "");
    let run = run_capped(&fx, &recipe, 100_000);
    assert!(run.success(), "{run:?}");
    let log = fx.log();
    assert!(log.contains(&"o".repeat(5_000)), "all of standard output");
    assert!(log.contains(&"e".repeat(5_000)), "all of standard error");
    assert!(!log.contains("output truncated"), "{log}");
    // The deployed limit is the one `run_recipe` passes.
    assert_eq!(MAX_RECIPE_LOG_BYTES, 8 * 1024 * 1024);
}
