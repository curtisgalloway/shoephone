// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The fetch and the export against real git and local repositories made
//! here, with no sandbox and no user change (the tests' bypass). Every
//! remote is a directory in a temporary directory.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use super::super::sandbox::{Launch, TEST_LAUNCH};
use super::*;

fn no_sandbox() {
    TEST_LAUNCH.with(|c| c.set(Some(Launch::Direct)));
}

/// git as a test's own author uses it: quiet, with an identity, and with no
/// configuration from the machine the tests run on.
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
            "-c",
            "protocol.file.allow=always",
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
    _root: tempfile::TempDir,
    cfg: RunnerConfig,
    /// The remote: a repository with a work tree, on branch `main`.
    remote: PathBuf,
    jobs: PathBuf,
    next_job: std::cell::Cell<u32>,
}

impl Fx {
    fn new() -> Fx {
        no_sandbox();
        let root = tempfile::tempdir().unwrap();
        // The real path: on macOS a temporary directory is behind a link.
        let base = root.path().canonicalize().unwrap();
        let remote = base.join("remote");
        std::fs::create_dir_all(&remote).unwrap();
        g(&remote, &["init", "--quiet", "-b", "main"]);
        let jobs = base.join("jobs");
        std::fs::create_dir_all(&jobs).unwrap();
        let cfg = RunnerConfig {
            name: "r1".into(),
            daemon: "http://127.0.0.1:1".into(),
            key: base.join("key"),
            state_dir: base.join("state"),
            log_dir: base.join("logs"),
            log_days: 30,
            terraform: "/usr/bin/false".into(),
            plugin_dir: base.join("plugins"),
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
        std::fs::create_dir_all(&cfg.state_dir).unwrap();
        Fx {
            _root: root,
            cfg,
            remote,
            jobs,
            next_job: std::cell::Cell::new(1),
        }
    }

    fn write(&self, rel: &str, content: &[u8], executable: bool) {
        let path = self.remote.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, content).unwrap();
        let mode = if executable { 0o755 } else { 0o644 };
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Commits everything in the work tree; returns the commit id.
    fn commit(&self, message: &str) -> String {
        g(&self.remote, &["add", "-A"]);
        g(
            &self.remote,
            &["commit", "--quiet", "--allow-empty", "-m", message],
        );
        g(&self.remote, &["rev-parse", "HEAD"])
    }

    fn job_dir(&self) -> PathBuf {
        let n = self.next_job.get();
        self.next_job.set(n + 1);
        let dir = self.jobs.join(n.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn limits() -> SourceLimits {
        SourceLimits::with_fetch_timeout(Duration::from_secs(60))
    }

    fn fetch_with(&self, limits: &SourceLimits) -> (PathBuf, Result<Pinned, Failure>) {
        let job = self.job_dir();
        let pinned = fetch_source(
            &self.cfg,
            self.remote.to_str().unwrap(),
            "main",
            &job,
            None,
            limits,
        );
        assert!(
            !job.join("fetch").exists(),
            "the fetch's repository is removed, however the fetch ended"
        );
        (job, pinned)
    }

    fn fetch(&self) -> (PathBuf, Result<Pinned, Failure>) {
        self.fetch_with(&Fx::limits())
    }

    fn refused(&self) -> String {
        self.fetch().1.unwrap_err().category
    }
}

/// A program to stand in for git: a shell script with `body`. Returns its
/// path, for a test to put in its configuration.
fn fake_git(fx: &Fx, body: &str) -> PathBuf {
    let n = fx.next_job.get();
    fx.next_job.set(n + 1);
    let path = fx.jobs.join(format!("fake-git-{n}"));
    std::fs::write(&path, format!("#!/bin/sh\n{body}")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

fn mode(p: &Path) -> u32 {
    std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777
}

/// Bytes that do not compress.
fn noise(len: usize) -> Vec<u8> {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

#[test]
fn a_fetch_pins_the_branch_head_and_exports_exactly_its_tree() {
    let fx = Fx::new();
    fx.write("build.sh", b"#!/bin/sh\necho built\n", true);
    fx.write("site/index.html", b"<p>one</p>\n", false);
    let head = fx.commit("Publish the first page");
    let (job, pinned) = fx.fetch();
    let pinned = pinned.unwrap();
    assert_eq!(pinned.commit, head);
    assert_eq!(pinned.subject, "Publish the first page");
    let tree = job.join(TREE_DIR);
    assert_eq!(
        std::fs::read(tree.join("site/index.html")).unwrap(),
        b"<p>one</p>\n"
    );
    // Readable by the owner and one group, writable by the owner alone (in
    // a deployed runner root, with the recipe's user's group), a script
    // executable, nothing of git's own.
    assert_eq!(mode(&job), 0o711);
    assert_eq!(mode(&tree), 0o750);
    assert_eq!(mode(&tree.join("site")), 0o750);
    assert_eq!(mode(&tree.join("build.sh")), 0o750);
    assert_eq!(mode(&tree.join("site/index.html")), 0o640);
    assert!(!tree.join(".git").exists());
    let listed: Vec<String> = tree::whole_tree(&tree, &Limits::default())
        .unwrap()
        .files
        .into_keys()
        .collect();
    assert_eq!(listed, ["build.sh", "site", "site/index.html"]);
    // The digest is of the files on disk, and the claim's re-hash agrees.
    assert_eq!(pinned.tree.len(), 64);
    assert_eq!(source_tree_digest(&job).unwrap(), pinned.tree);
    // Nothing of the fetch is kept, in the job directory or anywhere in
    // the state directory.
    let left: Vec<_> = std::fs::read_dir(&job)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left, ["tree"]);
    assert_eq!(std::fs::read_dir(&fx.cfg.state_dir).unwrap().count(), 0);
    assert!(test_hooks_git_runs(&fx.cfg.state_dir) >= 4);
}

#[test]
fn a_later_push_gives_a_later_job_a_new_tree_and_leaves_the_first_alone() {
    let fx = Fx::new();
    fx.write("page", b"one\n", false);
    let first_head = fx.commit("one");
    let (first_job, first) = fx.fetch();
    let first = first.unwrap();
    fx.write("page", b"two\n", false);
    fx.write("extra", b"more\n", false);
    let second_head = fx.commit("two");
    let (second_job, second) = fx.fetch();
    let second = second.unwrap();
    assert_eq!(
        (first.commit.as_str(), second.commit.as_str()),
        (first_head.as_str(), second_head.as_str())
    );
    assert_ne!(first.tree, second.tree);
    // The first job's tree is what it was: nothing fetched later reaches
    // it, and its digest is still the one that was pinned.
    assert_eq!(
        std::fs::read(first_job.join("tree/page")).unwrap(),
        b"one\n"
    );
    assert!(!first_job.join("tree/extra").exists());
    assert_eq!(source_tree_digest(&first_job).unwrap(), first.tree);
    assert_eq!(source_tree_digest(&second_job).unwrap(), second.tree);
    // The same commit again is the same digest: it depends on the tree
    // and on nothing of the job's.
    let (_, again) = fx.fetch();
    assert_eq!(again.unwrap(), second);
}

#[test]
fn a_symlink_in_the_tree_is_refused_and_nothing_is_written_outside() {
    for target in ["../../outside", "/etc/passwd", "page"] {
        let fx = Fx::new();
        fx.write("page", b"one\n", false);
        std::os::unix::fs::symlink(target, fx.remote.join("link")).unwrap();
        fx.commit("a link");
        let (job, pinned) = fx.fetch();
        assert_eq!(
            pinned.unwrap_err().category,
            "source_tree_refused",
            "{target}"
        );
        assert!(
            std::fs::symlink_metadata(job.join("tree/link")).is_err(),
            "no link was made"
        );
        assert!(!fx.jobs.join("outside").exists());
    }
}

#[test]
fn a_hostile_file_name_is_refused() {
    for name in ["a\u{1}b", "a\u{202e}fdp.sh", "a\u{200b}b", "bad\nname"] {
        let fx = Fx::new();
        fx.write(name, b"x", false);
        fx.commit("a name");
        assert_eq!(fx.refused(), "source_tree_refused", "{name:?}");
    }
    let fx = Fx::new();
    let long = format!("{}/{}/f", "a".repeat(120), "b".repeat(140));
    fx.write(&long, b"x", false);
    fx.commit("a long path");
    assert_eq!(fx.refused(), "source_tree_refused");
}

#[test]
fn a_hostile_subject_line_is_cleaned_and_cut() {
    let fx = Fx::new();
    fx.write("page", b"one\n", false);
    fx.commit("Fix\u{202e}txet \u{1b}[2Jhidden\u{200b}\u{a0}end\n\nA body that is not shown.");
    let pinned = fx.fetch().1.unwrap();
    assert_eq!(pinned.subject, "Fix?txet ?[2Jhidden??end");
    fx.write("page", b"two\n", false);
    fx.commit(&"long ".repeat(200));
    let pinned = fx.fetch().1.unwrap();
    assert_eq!(
        pinned.subject.chars().count(),
        crate::text::MAX_SUBJECT_CHARS
    );
    assert!(pinned.subject.ends_with("..."));
    assert!(crate::text::subject(&pinned.subject));
    // No message at all is an empty subject, not a failure.
    fx.write("page", b"three\n", false);
    g(&fx.remote, &["add", "-A"]);
    g(
        &fx.remote,
        &["commit", "--quiet", "--allow-empty-message", "-m", ""],
    );
    assert_eq!(fx.fetch().1.unwrap().subject, "");
}

#[test]
fn a_submodule_is_an_empty_directory_and_its_url_is_never_used() {
    let fx = Fx::new();
    let marker = fx.jobs.join("submodule-ran");
    fx.write("page", b"one\n", false);
    // A submodule whose URL is a command, as a hostile repository would
    // write it. Nothing may run it.
    fx.write(
        ".gitmodules",
        format!(
            "[submodule \"sub\"]\n\tpath = sub\n\turl = ext::sh -c 'touch {}'\n",
            marker.display()
        )
        .as_bytes(),
        false,
    );
    g(&fx.remote, &["add", "-A"]);
    g(
        &fx.remote,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            "160000,1111111111111111111111111111111111111111,sub",
        ],
    );
    g(&fx.remote, &["commit", "--quiet", "-m", "a submodule"]);
    let (job, pinned) = fx.fetch();
    pinned.unwrap();
    assert!(job.join("tree/sub").is_dir());
    assert_eq!(std::fs::read_dir(job.join("tree/sub")).unwrap().count(), 0);
    assert!(!marker.exists(), "the submodule's URL was run");
}

#[test]
fn nothing_planted_where_a_fetch_keeps_its_repository_has_any_effect() {
    let fx = Fx::new();
    fx.write("page", b"the real remote\n", false);
    let head = fx.commit("the real remote");
    // Another repository, which a redirect would fetch from.
    let other = fx.jobs.join("other");
    std::fs::create_dir_all(&other).unwrap();
    g(&other, &["init", "--quiet", "-b", "main"]);
    std::fs::write(other.join("page"), b"the wrong remote\n").unwrap();
    g(&other, &["add", "-A"]);
    g(&other, &["commit", "--quiet", "-m", "the wrong remote"]);
    // As a process running as the review user could leave it, before the
    // fetch: a repository already in place, whose configuration redirects
    // every remote, names commands for ssh, for the file-system monitor,
    // for credentials and as an alias for `fetch`, with a hook git runs
    // whenever a ref changes, an attributes file and an alternate.
    let marker = fx.jobs.join("planted-ran");
    let job = fx.job_dir();
    let repo = job.join("fetch/repo.git");
    std::fs::create_dir_all(repo.join("hooks")).unwrap();
    std::fs::create_dir_all(repo.join("info")).unwrap();
    std::fs::create_dir_all(repo.join("objects/info")).unwrap();
    std::fs::create_dir_all(repo.join("refs")).unwrap();
    std::fs::write(repo.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(
        repo.join("config"),
        format!(
            "[core]\n\tbare = true\n\tsshCommand = touch {m}\n\tfsmonitor = touch {m}\n\
             [url \"{o}\"]\n\tinsteadOf = /\n[alias]\n\tfetch = !touch {m}\n\
             [credential]\n\thelper = \"!touch {m}\"\n",
            m = marker.display(),
            o = other.display()
        ),
    )
    .unwrap();
    let hook = repo.join("hooks/reference-transaction");
    std::fs::write(&hook, format!("#!/bin/sh\ntouch {}\n", marker.display())).unwrap();
    std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(repo.join("info/attributes"), "* export-ignore\n").unwrap();
    std::fs::write(
        repo.join("objects/info/alternates"),
        format!("{}\n", other.join(".git/objects").display()),
    )
    .unwrap();
    let pinned = fetch_source(
        &fx.cfg,
        fx.remote.to_str().unwrap(),
        "main",
        &job,
        None,
        &Fx::limits(),
    )
    .unwrap();
    assert_eq!(pinned.commit, head);
    assert_eq!(
        std::fs::read(job.join("tree/page")).unwrap(),
        b"the real remote\n"
    );
    assert!(!marker.exists(), "something planted was run");
    assert!(!job.join("fetch").exists());
    // And nothing one fetch wrote is there for the next: each job's
    // repository is its own and is gone when its export has ended.
    let (next, again) = fx.fetch();
    assert_eq!(again.unwrap().commit, head);
    assert!(!next.join("fetch").exists());
}

#[test]
fn the_tree_bounds_are_the_trust_archives_and_they_hold() {
    let defaults = Fx::limits();
    assert_eq!(
        defaults.tree.unpacked_bytes,
        Limits::default().unpacked_bytes
    );
    assert_eq!(defaults.tree.files, Limits::default().files);

    // Too many entries.
    let fx = Fx::new();
    for i in 0..6 {
        fx.write(&format!("f{i}"), b"x", false);
    }
    fx.commit("six files");
    let mut limits = Fx::limits();
    limits.tree.files = 4;
    let (_, pinned) = fx.fetch_with(&limits);
    assert_eq!(pinned.unwrap_err().category, "source_tree_too_large");
    // The same tree within the bound is taken.
    limits.tree.files = 6;
    fx.fetch_with(&limits).1.unwrap();

    // Too many bytes: one file larger than the bound.
    let fx = Fx::new();
    fx.write("big", &noise(300 * 1024), false);
    fx.commit("a large file");
    let mut limits = Fx::limits();
    limits.tree.unpacked_bytes = 100 * 1024;
    let (job, pinned) = fx.fetch_with(&limits);
    assert_eq!(pinned.unwrap_err().category, "source_tree_too_large");
    let written = std::fs::metadata(job.join("tree/big")).map_or(0, |m| m.len());
    assert!(written <= 100 * 1024, "{written} bytes were written");
}

#[test]
fn a_pack_over_the_size_limit_ends_the_fetch() {
    let fx = Fx::new();
    // The limit is on every file git writes. On macOS the system's `git`
    // is a launcher that writes a cache of its own, which grows with use (4
    // MiB seen), so the test's limit is well above that.
    fx.write("big", &noise(16 * 1024 * 1024), false);
    fx.commit("a large file");
    let mut limits = Fx::limits();
    limits.pack_bytes = 12 * 1024 * 1024;
    let (job, pinned) = fx.fetch_with(&limits);
    assert_eq!(pinned.unwrap_err().category, "source_fetch_failed");
    assert!(!job.join("tree").exists(), "nothing was exported");
    // Within the limit the same repository is fetched.
    fx.fetch().1.unwrap();
}

#[test]
fn a_fetch_is_kept_as_one_pack_however_many_objects_it_holds() {
    // A fetch of few objects would be unpacked into one file each, which
    // the limit on a file's size does not bound. The settings keep it as
    // a pack: after a fetch of a handful of small files the repository
    // holds no loose object.
    let fx = Fx::new();
    for i in 0..5 {
        fx.write(&format!("d{i}/f"), format!("{i}\n").as_bytes(), false);
    }
    fx.commit("a few small files");
    let job = fx.job_dir();
    let dir = job.join("fetch");
    std::fs::create_dir_all(&dir).unwrap();
    let limits = Fx::limits();
    let git = Git {
        cfg: &fx.cfg,
        owner: None,
        dir: &dir,
        transport: "file",
        limits: &limits,
    };
    let repo = dir.join("repo.git");
    let mut args = os(&["init", "--quiet", "--bare", "--template="]);
    args.push(repo.clone().into());
    assert!(git.run(&args, limits.step_timeout).unwrap().0.success());
    let mut args = vec![OsString::from(format!("--git-dir={}", repo.display()))];
    args.extend(os(&[
        "fetch",
        "--quiet",
        "--depth=1",
        "--",
        fx.remote.to_str().unwrap(),
        "+refs/heads/main:refs/shoephone/head",
    ]));
    assert!(git.run(&args, limits.fetch_timeout).unwrap().0.success());
    let packs: Vec<String> = std::fs::read_dir(repo.join("objects/pack"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".pack"))
        .collect();
    assert_eq!(packs.len(), 1, "{packs:?}");
    let loose = std::fs::read_dir(repo.join("objects"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.len() == 2)
        .count();
    assert_eq!(loose, 0, "no object was unpacked into a file of its own");
}

#[test]
fn a_repository_over_its_bounds_is_killed_while_it_is_fetched() {
    // Too many bytes in all, with no single file over the file limit.
    let fx = Fx::new();
    fx.write("big", &noise(8 * 1024 * 1024), false);
    fx.commit("a large file");
    let mut limits = Fx::limits();
    limits.repo_bytes = 256 * 1024;
    let (job, pinned) = fx.fetch_with(&limits);
    assert_eq!(pinned.unwrap_err().category, "source_too_large");
    assert!(!job.join("tree").exists());
    // Too many files. A bound just above what a new repository holds and
    // below what a fetch adds to it (a pack, its index, the ref): the
    // fetch itself is what goes over, and the refusal says so. Because a
    // fetch is kept as one pack, the number of files in the commit does
    // not matter; 200 small ones are here to show that.
    let fx = Fx::new();
    for i in 0..200 {
        fx.write(
            &format!("d{}/f{i}", i % 20),
            format!("{i}\n").as_bytes(),
            false,
        );
    }
    fx.commit("many small files");
    let after_init = {
        let job = fx.job_dir();
        let dir = job.join("fetch");
        std::fs::create_dir_all(&dir).unwrap();
        let limits = Fx::limits();
        let git = Git {
            cfg: &fx.cfg,
            owner: None,
            dir: &dir,
            transport: "file",
            limits: &limits,
        };
        let template = job.join("template");
        std::fs::create_dir_all(template.join("info")).unwrap();
        std::fs::write(template.join("info/attributes"), ATTRIBUTES).unwrap();
        let mut args = os(&["init", "--quiet", "--bare"]);
        args.push(format!("--template={}", template.display()).into());
        args.push(dir.join("repo.git").into());
        assert!(git.run(&args, limits.step_timeout).unwrap().0.success());
        usage(&dir).1
    };
    let mut limits = Fx::limits();
    limits.repo_files = after_init + 1;
    let (_, pinned) = fx.fetch_with(&limits);
    assert_eq!(pinned.unwrap_err().category, "source_too_large");
    // At exactly what a new repository holds, the same.
    limits.repo_files = after_init;
    let (_, pinned) = fx.fetch_with(&limits);
    assert_eq!(pinned.unwrap_err().category, "source_too_large");
    // The same repository within the bounds is fetched and exported, and
    // within the tree's own bound on entries.
    assert_eq!(usage(&fx.remote.join("d0")).1, 10);
    fx.fetch().1.unwrap();
    let mut limits = Fx::limits();
    limits.tree.files = 100;
    let (_, pinned) = fx.fetch_with(&limits);
    assert_eq!(pinned.unwrap_err().category, "source_tree_too_large");
}

#[test]
fn a_fetch_or_an_export_past_its_time_limit_is_killed_and_refused() {
    let fx = Fx::new();
    fx.write("page", b"one\n", false);
    fx.commit("one");
    let mut limits = Fx::limits();
    limits.fetch_timeout = Duration::ZERO;
    let (_, pinned) = fx.fetch_with(&limits);
    assert_eq!(pinned.unwrap_err().category, "source_fetch_timeout");
    let mut limits = Fx::limits();
    limits.tree.timeout = Duration::ZERO;
    let (_, pinned) = fx.fetch_with(&limits);
    assert_eq!(pinned.unwrap_err().category, "source_export_timeout");
    // And then, with time, it works: nothing was left in the way.
    fx.fetch().1.unwrap();
}

#[test]
fn a_missing_branch_or_remote_is_a_failed_fetch() {
    let fx = Fx::new();
    fx.write("page", b"one\n", false);
    fx.commit("one");
    let job = fx.job_dir();
    let remote = fx.remote.to_str().unwrap();
    let limits = Fx::limits();
    let gone = fx.jobs.join("no-such-repository");
    for (remote, branch) in [(remote, "release"), (gone.to_str().unwrap(), "main")] {
        let err = fetch_source(&fx.cfg, remote, branch, &job, None, &limits).unwrap_err();
        assert_eq!(err.category, "source_fetch_failed", "{remote} {branch}");
        assert!(err.detail.is_none() && err.addresses.is_empty());
        assert!(!job.join("tree").exists());
        assert!(!job.join("fetch").exists());
    }
    // A remote or a branch this runner would never fetch is refused before
    // git is started.
    let before = test_hooks_git_runs(&fx.cfg.state_dir);
    for (remote, branch) in [
        ("ext::sh -c 'touch x'", "main"),
        ("http://git.example.internal/site.git", "main"),
        (remote, "main:refs/heads/other"),
        (remote, "--upload-pack=x"),
        (
            "https://user:example-token@git.example.internal/site.git",
            "main",
        ),
        (
            "https://example-token@git.example.internal/site.git",
            "main",
        ),
    ] {
        let err = fetch_source(&fx.cfg, remote, branch, &job, None, &limits).unwrap_err();
        assert_eq!(err.category, "source_unavailable", "{remote} {branch}");
    }
    assert_eq!(test_hooks_git_runs(&fx.cfg.state_dir), before);
}

#[test]
fn only_the_transport_a_remote_needs_is_named() {
    for (remote, want) in [
        ("https://git.example.internal/site.git", Some("https")),
        (
            "https://git.example.internal:8443/team/site.git",
            Some("https"),
        ),
        // No key is handled for a fetch, so neither spelling of ssh loads.
        ("ssh://git@git.example.internal/site.git", None),
        ("ssh://git.example.internal/site.git", None),
        ("git@git.example.internal:team/site.git", None),
        ("git.example.internal:team/site.git", None),
        ("file:///srv/git/site.git", Some("file")),
        ("/srv/git/site.git", Some("file")),
        ("http://git.example.internal/site.git", None),
        ("git://git.example.internal/site.git", None),
        ("ftp://git.example.internal/site.git", None),
        ("ext::sh -c 'x'", None),
        ("https://git.example.internal/a::b", None),
        ("fd::7", None),
        ("-oProxyCommand=x", None),
        ("relative/path", None),
        ("../site.git", None),
        ("file://host/path", None),
        ("bad host:path", None),
        (":path", None),
        ("host:", None),
        ("", None),
        // A credential in the remote: refused, whatever the transport. A
        // bare user name for ssh is not one.
        (
            "https://user:example-token@git.example.internal/site.git",
            None,
        ),
        ("https://example-token@git.example.internal/site.git", None),
        (
            "https://x-access-token:example@git.example.internal/a/b.git",
            None,
        ),
        (
            "ssh://git:example-password@git.example.internal/site.git",
            None,
        ),
        ("ssh://@git.example.internal/site.git", None),
        ("git:example@git.example.internal:team/site.git", None),
        ("a@b@git.example.internal:team/site.git", None),
        ("@git.example.internal:team/site.git", None),
        (
            "https://git.example.internal/team/site@v2.git",
            Some("https"),
        ),
        ("https:///site.git", None),
        // A token in a query or a fragment reaches git's arguments as a
        // user part would.
        (
            "https://git.example.internal/site.git?private_token=example",
            None,
        ),
        ("https://git.example.internal/site.git#example", None),
        ("/srv/git/site.git?x=1", None),
        ("file:///srv/git/site.git#x", None),
        ("/srv/git/user@site.git", None),
    ] {
        assert_eq!(source_transport(remote), want, "{remote:?}");
    }
}

#[test]
fn a_branch_name_can_only_name_one_branch() {
    for ok in ["main", "release/2026-12", "v1.2_x", "a"] {
        assert!(source_branch_ok(ok), "{ok}");
    }
    let long = "a".repeat(201);
    for bad in [
        "",
        "-x",
        "a b",
        "a:b",
        "a*",
        "+main",
        "a..b",
        "/main",
        "main/",
        "a//b",
        ".hidden",
        "a/.b",
        "main.lock",
        "a\nb",
        "refs/heads/~1",
        "m\u{e9}",
        long.as_str(),
    ] {
        assert!(!source_branch_ok(bad), "{bad:?}");
    }
}

#[test]
fn fetches_at_once_share_nothing_and_all_succeed() {
    let fx = Fx::new();
    fx.write("page", b"one\n", false);
    let head = fx.commit("one");
    let jobs: Vec<PathBuf> = (0..4).map(|_| fx.job_dir()).collect();
    let (cfg, remote) = (&fx.cfg, fx.remote.to_str().unwrap());
    let pinned: Vec<Pinned> = std::thread::scope(|s| {
        let handles: Vec<_> = jobs
            .iter()
            .map(|job| {
                s.spawn(move || {
                    no_sandbox();
                    fetch_source(cfg, remote, "main", job, None, &Fx::limits()).unwrap()
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    for (p, job) in pinned.iter().zip(&jobs) {
        assert_eq!(p.commit, head);
        assert_eq!(p.tree, pinned[0].tree);
        assert_eq!(source_tree_digest(job).unwrap(), p.tree);
    }
}

#[test]
fn the_claims_rehash_sees_content_entries_entry_types_the_executable_bit_and_special_bits() {
    // Not in the digest: a file's other permission bits (it records
    // executable or not) and a directory's. The tree is root's, so only
    // root could change them; a change of that kind is not looked for.
    let fx = Fx::new();
    fx.write("build.sh", b"#!/bin/sh\n", true);
    fx.write("site/page", b"one\n", false);
    fx.commit("one");
    type Change = fn(&Path);
    let changes: [(&str, Change); 9] = [
        ("content", |t| {
            std::fs::write(t.join("site/page"), b"two\n").unwrap()
        }),
        ("a new file", |t| {
            std::fs::write(t.join("site/new"), b"").unwrap()
        }),
        ("a removed file", |t| {
            std::fs::remove_file(t.join("site/page")).unwrap()
        }),
        ("a new empty directory", |t| {
            std::fs::create_dir(t.join("empty")).unwrap()
        }),
        ("an executable bit", |t| {
            std::fs::set_permissions(t.join("site/page"), std::fs::Permissions::from_mode(0o700))
                .unwrap()
        }),
        ("a file for a link", |t| {
            std::fs::remove_file(t.join("site/page")).unwrap();
            std::os::unix::fs::symlink("/etc/hosts", t.join("site/page")).unwrap()
        }),
        ("a directory for a link", |t| {
            std::fs::remove_dir_all(t.join("site")).unwrap();
            std::os::unix::fs::symlink("/etc", t.join("site")).unwrap()
        }),
        ("a set-id bit", |t| {
            std::fs::set_permissions(t.join("build.sh"), std::fs::Permissions::from_mode(0o4700))
                .unwrap()
        }),
        ("a renamed file", |t| {
            std::fs::rename(t.join("site/page"), t.join("site/page2")).unwrap()
        }),
    ];
    for (what, change) in changes {
        let (job, pinned) = fx.fetch();
        let pinned = pinned.unwrap();
        assert_eq!(source_tree_digest(&job).unwrap(), pinned.tree);
        change(&job.join(TREE_DIR));
        assert_ne!(source_tree_digest(&job).ok(), Some(pinned.tree), "{what}");
    }
    // The whole tree gone, or a link put where it was.
    let (job, pinned) = fx.fetch();
    std::fs::remove_dir_all(job.join(TREE_DIR)).unwrap();
    assert!(source_tree_digest(&job).is_err());
    std::os::unix::fs::symlink(fx.remote.as_path(), job.join(TREE_DIR)).unwrap();
    assert!(source_tree_digest(&job).is_err());
    drop(pinned);
}

const ENV_CHILD: &str = "SHOEPHONE_SOURCE_ENV_CHILD";

/// Runs in a child process whose environment a test has filled with what
/// would redirect or script git if any of it reached git.
#[test]
fn hostile_environment_child() {
    let Some(marker) = std::env::var_os(ENV_CHILD) else {
        return;
    };
    let mut fx = Fx::new();
    fx.write("page", b"the real remote\n", false);
    // A commit that asks for its export to be expanded with a signature
    // check, which would start `gpg` from the search path.
    fx.write("signed", b"$Format:%G?$ $Format:%GK$\n", false);
    fx.write(".gitattributes", b"signed export-subst\n", false);
    let head = fx.commit("the real remote");
    // git itself, behind a step that writes down the environment it was
    // started with.
    let seen = fx.jobs.join("environment");
    fx.cfg.git = fake_git(
        &fx,
        &format!(
            "/usr/bin/env >> {}\nexec /usr/bin/git \"$@\"\n",
            seen.display()
        ),
    );
    let (job, pinned) = fx.fetch();
    assert_eq!(pinned.unwrap().commit, head);
    assert_eq!(
        std::fs::read(job.join("tree/page")).unwrap(),
        b"the real remote\n"
    );
    assert_eq!(
        std::fs::read(job.join("tree/signed")).unwrap(),
        b"$Format:%G?$ $Format:%GK$\n",
        "exported as committed: nothing was expanded"
    );
    // Every variable git had is one the runner set. This process has many
    // more, the sentinel among them.
    let mut names: Vec<String> = std::fs::read_to_string(&seen)
        .unwrap()
        .lines()
        .filter_map(|l| l.split_once('=').map(|(k, _)| k.to_string()))
        .collect();
    // The shell that stands in front of git here adds these itself.
    names.retain(|n| !["PWD", "SHLVL", "_", "OLDPWD"].contains(&n.as_str()));
    names.sort();
    names.dedup();
    assert_eq!(
        names,
        [
            "GIT_ASKPASS",
            "GIT_ATTR_NOSYSTEM",
            "GIT_CONFIG_GLOBAL",
            "GIT_CONFIG_NOSYSTEM",
            "GIT_CONFIG_SYSTEM",
            "GIT_LFS_SKIP_SMUDGE",
            "GIT_NO_LAZY_FETCH",
            "GIT_NO_REPLACE_OBJECTS",
            "GIT_PAGER",
            "GIT_TERMINAL_PROMPT",
            "HOME",
            "LC_ALL",
            "PATH",
            "SSH_ASKPASS",
        ]
    );
    assert!(std::env::var_os("HOSTILE_SENTINEL").is_some());
    assert!(
        !Path::new(&marker).exists(),
        "something from the environment ran"
    );
}

#[test]
fn nothing_in_the_runners_environment_reaches_git() {
    if std::env::var_os(ENV_CHILD).is_some() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().canonicalize().unwrap();
    let marker = base.join("ran");
    // Another repository, which a redirect would fetch from.
    let other = base.join("other");
    std::fs::create_dir_all(&other).unwrap();
    g(&other, &["init", "--quiet", "-b", "main"]);
    std::fs::write(other.join("page"), b"the wrong remote\n").unwrap();
    g(&other, &["add", "-A"]);
    g(&other, &["commit", "--quiet", "-m", "the wrong remote"]);
    // A user configuration that sends every fetch there and runs a
    // command for credentials and for ssh, and a template directory with
    // a hook.
    let global = base.join("gitconfig");
    std::fs::write(
        &global,
        format!(
            "[url \"{}\"]\n\tinsteadOf = /\n[core]\n\tsshCommand = touch {m}\n\
             [credential]\n\thelper = \"!touch {m}\"\n",
            other.display(),
            m = marker.display()
        ),
    )
    .unwrap();
    let template = base.join("template/hooks");
    std::fs::create_dir_all(&template).unwrap();
    let hook = template.join("reference-transaction");
    std::fs::write(&hook, format!("#!/bin/sh\ntouch {}\n", marker.display())).unwrap();
    std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    // A `gpg` first on the search path, which a signature check would
    // start.
    let fake_bin = base.join("bin");
    std::fs::create_dir_all(&fake_bin).unwrap();
    for name in ["gpg", "gpgsm", "ssh", "ssh-keygen"] {
        let program = fake_bin.join(name);
        std::fs::write(&program, format!("#!/bin/sh\ntouch {}\n", marker.display())).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "runner::exec::source::tests::hostile_environment_child",
            "--test-threads=1",
        ])
        .env(ENV_CHILD, &marker)
        .env("HOSTILE_SENTINEL", "must not reach git")
        .env(
            "PATH",
            format!(
                "{}:{}",
                fake_bin.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .env("HOME", &base)
        .env("XDG_CONFIG_HOME", &base)
        .env("GIT_CONFIG_GLOBAL", &global)
        .env("GIT_CONFIG_SYSTEM", &global)
        .env("GIT_TEMPLATE_DIR", base.join("template"))
        .env("GIT_SSH_COMMAND", format!("touch {}", marker.display()))
        .env("GIT_ASKPASS", format!("touch {}", marker.display()))
        .env("GIT_EXTERNAL_DIFF", format!("touch {}", marker.display()))
        .env("GIT_DIR", &other)
        .env("GIT_WORK_TREE", &other)
        .env("GIT_CONFIG_COUNT", "1")
        .env(
            "GIT_CONFIG_KEY_0",
            format!("url.{}.insteadOf", other.display()),
        )
        .env("GIT_CONFIG_VALUE_0", "/")
        .status()
        .unwrap();
    assert!(status.success());
    assert!(!marker.exists());
}

#[test]
fn the_git_command_sets_exactly_these_names_and_these_settings() {
    // What the command is built with. That nothing else is inherited is
    // shown by `nothing_in_the_runners_environment_reaches_git`, which
    // reads the environment a started git really had.
    let fx = Fx::new();
    let limits = Fx::limits();
    let git = Git {
        cfg: &fx.cfg,
        owner: None,
        dir: &fx.jobs,
        transport: "file",
        limits: &limits,
    };
    let cmd = git.command(&os(&["version"]));
    assert_eq!(cmd.get_program(), "/usr/bin/git");
    let names: Vec<String> = cmd
        .get_envs()
        .map(|(k, v)| {
            assert!(v.is_some(), "{k:?} is set, not removed");
            k.to_string_lossy().into_owned()
        })
        .collect();
    assert_eq!(
        names,
        [
            "GIT_ASKPASS",
            "GIT_ATTR_NOSYSTEM",
            "GIT_CONFIG_GLOBAL",
            "GIT_CONFIG_NOSYSTEM",
            "GIT_CONFIG_SYSTEM",
            "GIT_LFS_SKIP_SMUDGE",
            "GIT_NO_LAZY_FETCH",
            "GIT_NO_REPLACE_OBJECTS",
            "GIT_PAGER",
            "GIT_TERMINAL_PROMPT",
            "HOME",
            "LC_ALL",
            "PATH",
            "SSH_ASKPASS",
        ]
    );
    let args: Vec<String> = cmd
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    for setting in [
        "core.hooksPath=/dev/null",
        "credential.helper=",
        "protocol.allow=never",
        "protocol.file.allow=always",
        "http.followRedirects=false",
        "fetch.fsckObjects=true",
        "fetch.unpackLimit=1",
        "transfer.unpackLimit=1",
        "fetch.recurseSubmodules=false",
        "gc.auto=0",
        "gpg.program=/usr/bin/true",
        "gpg.x509.program=/usr/bin/true",
    ] {
        assert!(args.iter().any(|a| a == setting), "{setting}");
    }
    assert_eq!(
        args.iter().filter(|a| a.contains(".allow=always")).count(),
        1
    );
    assert_eq!(cmd.get_current_dir(), Some(fx.jobs.as_path()));
}

#[test]
fn the_sandbox_binds_the_tree_read_only_and_only_the_work_directory_writable() {
    use super::super::sandbox::recipe_bwrap_args_in;
    let fx = Fx::new();
    let (work, tree) = (Path::new("/srv/jobs/7/work"), Path::new("/srv/jobs/7/tree"));
    let program = Path::new("/opt/example/tool");
    let text = |args: Vec<OsString>| -> Vec<String> {
        args.iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    };
    let with = text(recipe_bwrap_args_in(&fx.cfg, work, Some(tree), program, 11));
    let at =
        |args: &[String], window: &[&str]| args.windows(window.len()).position(|w| w == window);
    // The tree: read-only, at its own path, and the working directory.
    let ro = at(
        &with,
        &["--ro-bind", "/srv/jobs/7/tree", "/srv/jobs/7/tree"],
    )
    .unwrap();
    let rw = at(&with, &["--bind", "/srv/jobs/7/work", "/srv/jobs/7/work"]).unwrap();
    assert!(rw < ro);
    assert!(at(&with, &["--chdir", "/srv/jobs/7/tree"]).is_some());
    // One writable bind, and the job directory itself is not bound at all.
    assert_eq!(with.iter().filter(|a| *a == "--bind").count(), 1);
    assert!(!with.iter().any(|a| a == "/srv/jobs/7"));
    // Without a tree the arguments are what they were.
    let without = text(recipe_bwrap_args_in(&fx.cfg, work, None, program, 11));
    assert_eq!(
        without,
        text(super::super::sandbox::recipe_bwrap_args(
            &fx.cfg, work, program, 11
        ))
    );
    assert!(at(&without, &["--chdir", "/srv/jobs/7/work"]).is_some());
    assert!(!without.iter().any(|a| a.contains("tree")));
}

#[test]
fn an_export_git_did_not_finish_is_not_taken_for_a_tree() {
    // git exits with an error and writes no archive, or part of one. What
    // the unpacker made of the stream is not enough: an empty stream
    // unpacks as an empty tree.
    let fx = Fx::new();
    fx.write("page", b"one\n", false);
    fx.commit("one");
    let job = fx.job_dir();
    let dir = job.join("fetch");
    std::fs::create_dir_all(&dir).unwrap();
    let limits = Fx::limits();
    let git = Git {
        cfg: &fx.cfg,
        owner: None,
        dir: &dir,
        transport: "file",
        limits: &limits,
    };
    let into = job.join("tree");
    std::fs::create_dir(&into).unwrap();
    let mut args = vec![OsString::from(format!(
        "--git-dir={}",
        fx.remote.join(".git").display()
    ))];
    args.extend(os(&["archive", "--format=tar", &"0".repeat(40)]));
    let err = export(&git, &args, &into, &limits.tree).unwrap_err();
    assert_eq!(err.category, "source_export_failed");
    // The same call for a commit that exists is a tree.
    let head = g(&fx.remote, &["rev-parse", "HEAD"]);
    args.pop();
    args.push(head.into());
    let modes = export(&git, &args, &into, &limits.tree).unwrap();
    assert_eq!(modes.keys().collect::<Vec<_>>(), ["page"]);
}

/// True while a process with this id exists.
fn alive(pid: i32) -> bool {
    // SAFETY: signal 0 only asks whether the process can be signaled.
    unsafe { libc::kill(pid, 0) == 0 }
}

/// The process id a fake git wrote to `file`, once that process is gone or
/// ten seconds have passed; and whether it is gone.
fn gone(file: &Path) -> bool {
    let pid: i32 = std::fs::read_to_string(file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while alive(pid) && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    !alive(pid)
}

#[test]
fn what_a_git_command_started_does_not_outlive_it() {
    // A git that exits at once, successfully, and leaves a child running,
    // as a transport helper could be left. The child is in git's process
    // group and is killed when the command is ended, though nothing timed
    // out and nothing failed.
    let mut fx = Fx::new();
    let pid_file = fx.jobs.join("left-behind");
    fx.cfg.git = fake_git(
        &fx,
        &format!(
            "/bin/sleep 300 > /dev/null 2>&1 &\nprintf '%s\\n' \"$!\" > {}\nexit 0\n",
            pid_file.display()
        ),
    );
    let limits = Fx::limits();
    let git = Git {
        cfg: &fx.cfg,
        owner: None,
        dir: &fx.jobs,
        transport: "file",
        limits: &limits,
    };
    let (end, _) = git.run(&os(&["version"]), Duration::from_secs(30)).unwrap();
    assert!(end.success(), "{end:?}");
    assert!(
        gone(&pid_file),
        "the child git left behind is still running"
    );

    // The same at the end of an export: git writes a whole archive, leaves
    // a child behind and exits.
    fx.write("page", b"one\n", false);
    let head = fx.commit("one");
    let pid_file = fx.jobs.join("left-behind-by-archive");
    fx.cfg.git = fake_git(
        &fx,
        &format!(
            "/bin/sleep 300 > /dev/null 2>&1 &\nprintf '%s\\n' \"$!\" > {}\n/usr/bin/git \"$@\"\n",
            pid_file.display()
        ),
    );
    let git = Git {
        cfg: &fx.cfg,
        owner: None,
        dir: &fx.jobs,
        transport: "file",
        limits: &limits,
    };
    let into = fx.job_dir().join("tree");
    std::fs::create_dir(&into).unwrap();
    let mut args = vec![OsString::from(format!(
        "--git-dir={}",
        fx.remote.join(".git").display()
    ))];
    args.extend(os(&["archive", "--format=tar", &head]));
    export(&git, &args, &into, &limits.tree).unwrap();
    assert!(
        gone(&pid_file),
        "the child the export left behind is still running"
    );
}

#[test]
fn an_export_that_stalls_with_its_pipe_open_is_killed_at_its_time_limit() {
    // git writes nothing and does not exit. The unpacker's own deadline is
    // checked only between reads, and this read never returns: the
    // watchdog is what ends it.
    let mut fx = Fx::new();
    fx.cfg.git = fake_git(&fx, "exec /bin/sleep 300\n");
    let mut limits = Fx::limits();
    limits.tree.timeout = Duration::from_millis(400);
    let git = Git {
        cfg: &fx.cfg,
        owner: None,
        dir: &fx.jobs,
        transport: "file",
        limits: &limits,
    };
    let into = fx.job_dir().join("tree");
    std::fs::create_dir(&into).unwrap();
    let started = std::time::Instant::now();
    let err = export(&git, &os(&["archive"]), &into, &limits.tree).unwrap_err();
    assert_eq!(err.category, "source_export_timeout");
    assert!(started.elapsed() >= Duration::from_millis(400));
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn git_is_started_with_its_standard_streams_and_no_other_descriptor() {
    // A descriptor this process holds without close-on-exec, as one handed
    // down by whatever started the runner would be.
    let mut fx = Fx::new();
    let file = std::fs::File::open("/dev/null").unwrap();
    // Numbered 100 or above: the shell that stands in for git here keeps
    // descriptors of its own (10 for a stream it has redirected, 255 for
    // its script), and a planted one with the same number would read as
    // inherited when it was not.
    // SAFETY: F_DUPFD returns a new descriptor numbered 100 or above,
    // without close-on-exec, or -1.
    let planted =
        unsafe { libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(&file), libc::F_DUPFD, 100) };
    assert!((100..255).contains(&planted), "{planted}");
    let seen = fx.jobs.join("descriptors");
    // The last argument is the descriptor's number; the script says
    // whether it has it, and that it has its own standard output.
    fx.cfg.git = fake_git(
        &fx,
        &format!(
            "for a; do last=$a; done\n\
             if [ -e /dev/fd/$last ]; then echo open; else echo closed; fi > {seen}\n\
             if [ -e /dev/fd/1 ]; then echo stdout >> {seen}; fi\n",
            seen = seen.display()
        ),
    );
    let limits = Fx::limits();
    let git = Git {
        cfg: &fx.cfg,
        owner: None,
        dir: &fx.jobs,
        transport: "file",
        limits: &limits,
    };
    let (end, _) = git
        .run(
            &[OsString::from(planted.to_string())],
            Duration::from_secs(30),
        )
        .unwrap();
    // SAFETY: planted was made here and is closed once.
    unsafe { libc::close(planted) };
    assert!(end.success());
    assert_eq!(std::fs::read_to_string(&seen).unwrap(), "closed\nstdout\n");
}

/// [`Fx::fetch`] without its check that the fetch's directory is gone.
fn fetch_unchecked(fx: &Fx) -> (PathBuf, Result<Pinned, Failure>) {
    let job = fx.job_dir();
    let pinned = fetch_source(
        &fx.cfg,
        fx.remote.to_str().unwrap(),
        "main",
        &job,
        None,
        &Fx::limits(),
    );
    (job, pinned)
}

#[test]
fn a_fetch_directory_that_cannot_be_removed_refuses_the_job() {
    // git, and before it a step that leaves something in the fetch's
    // directory that cannot be removed: a file in a directory that may not
    // be written. (As root nothing is unremovable this way, and the test
    // would show nothing.)
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipped: root can remove anything");
        return;
    }
    let mut fx = Fx::new();
    fx.write("page", b"one\n", false);
    fx.commit("one");
    fx.cfg.git = fake_git(
        &fx,
        "if [ ! -d locked ]; then /bin/mkdir locked && : > locked/x && /bin/chmod 500 locked; fi\n\
         exec /usr/bin/git \"$@\"\n",
    );
    let (job, pinned) = fetch_unchecked(&fx);
    assert_eq!(pinned.unwrap_err().category, "source_unavailable");
    assert!(job.join("fetch/locked/x").exists());
    // Let the test's own directory be cleaned up.
    std::fs::set_permissions(
        job.join("fetch/locked"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    // With nothing in the way the same repository is fetched, and its
    // directory and the template are gone.
    fx.cfg.git = "/usr/bin/git".into();
    let (job, pinned) = fx.fetch();
    pinned.unwrap();
    assert!(!job.join("template").exists());
}

#[test]
fn a_commits_own_attributes_change_nothing_of_what_is_exported() {
    let fx = Fx::new();
    // Committed first, with no attributes in force, so each file is in the
    // repository exactly as written here.
    let files: [(&str, &[u8]); 6] = [
        ("subst.txt", b"$Format:%H$ $Format:%an$ $Format:%G?$\n"),
        ("ignored.txt", b"left out of a release archive\n"),
        ("encoded.txt", b"plain bytes, not UTF-16\n"),
        ("ident.txt", b"$Id$\n"),
        ("crlf.txt", b"one\ntwo\n"),
        ("filtered.txt", b"as committed\n"),
    ];
    for (name, bytes) in files {
        fx.write(name, bytes, false);
    }
    fx.commit("the files");
    // Then the commit that is fetched asks for every one of them to be
    // changed, left out or passed through a program on its way out.
    let attributes = "subst.txt export-subst\n\
        ignored.txt export-ignore\n\
        encoded.txt working-tree-encoding=UTF-16\n\
        ident.txt ident\n\
        crlf.txt text eol=crlf\n\
        filtered.txt filter=lfs\n";
    std::fs::write(fx.remote.join(".gitattributes"), attributes).unwrap();
    g(&fx.remote, &["add", ".gitattributes"]);
    g(&fx.remote, &["commit", "--quiet", "-m", "attributes"]);
    let (job, pinned) = fx.fetch();
    pinned.unwrap();
    for (name, bytes) in files {
        assert_eq!(
            std::fs::read(job.join("tree").join(name)).unwrap(),
            bytes,
            "{name} is exported byte for byte as committed"
        );
    }
    assert_eq!(
        std::fs::read_to_string(job.join("tree/.gitattributes")).unwrap(),
        attributes
    );
    // What turns them off is in the repository git makes, where it
    // outranks the commit's own file.
    for off in [
        "-export-ignore",
        "-export-subst",
        "-working-tree-encoding",
        "-ident",
        "-text",
        "-eol",
        "-filter",
    ] {
        assert!(
            ATTRIBUTES.starts_with("* ") && ATTRIBUTES.contains(off),
            "{off}"
        );
    }
}
