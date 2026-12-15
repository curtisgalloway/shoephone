// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! `shoephone-runner run` and a termination signal, with the real binary.
//!
//! A runner with recipes takes the first `SIGTERM` as "stop": it finishes
//! and exits 0. A runner with no recipes installs no handler and is ended
//! by the signal, as it always was. The daemon these runners are pointed at
//! does not exist, so each is in its poll loop, backing off.
//!
//! Not run here: a second signal while a recipe is running. That needs a
//! recipe running under the real binary, which needs the sandbox.

use std::io::{BufRead, BufReader};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, Stdio};

const EXAMPLE: &str = include_str!("../contrib/runner/shoephone-runner.toml.example");

/// The example configuration with its paths moved under `dir`, its daemon
/// an address nothing listens on, and `more` appended.
fn config(dir: &Path, more: &str) -> String {
    let mut value: toml::Table = toml::from_str(EXAMPLE).unwrap();
    let key = dir.join("runner.key");
    ssh_key::PrivateKey::random(&mut ssh_key::rand_core::OsRng, ssh_key::Algorithm::Ed25519)
        .unwrap()
        .write_openssh_file(&key, ssh_key::LineEnding::LF)
        .unwrap();
    // A port that was free a moment ago: bound, read, and released.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let text = |p: std::path::PathBuf| toml::Value::String(p.display().to_string());
    value.insert("daemon".into(), format!("http://127.0.0.1:{port}").into());
    value.insert("key".into(), text(key));
    value.insert("state_dir".into(), text(dir.join("state")));
    value.insert("log_dir".into(), text(dir.join("logs")));
    format!("{}\n{more}", toml::to_string(&value).unwrap())
}

/// Starts the runner on `config`, waits until its loop has made a first
/// pass (it says when the next poll is), sends it `SIGTERM`, and returns
/// how it ended with everything it wrote to standard error.
fn run_then_terminate(config: &str) -> (std::process::ExitStatus, String) {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("r.toml");
    std::fs::write(&file, config).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_shoephone-runner"))
        .env("SHOEPHONE_RUNNER_ALLOW_TEST_HOOKS", "1")
        .args(["--config", file.to_str().unwrap(), "run"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    let mut said = String::new();
    for line in lines.by_ref() {
        let line = line.unwrap();
        said.push_str(&line);
        said.push('\n');
        if line.contains("next poll in") {
            break;
        }
    }
    assert!(said.contains("next poll in"), "the loop never ran: {said}");
    // SAFETY: kill with a child's own process id and a valid signal.
    assert_eq!(
        unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) },
        0
    );
    for line in lines {
        said.push_str(&line.unwrap());
        said.push('\n');
    }
    (child.wait().unwrap(), said)
}

#[test]
fn a_runner_with_recipes_stops_cleanly_on_the_first_signal() {
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("rotate-logs");
    std::fs::write(&program, b"#!/bin/sh\nexit 0\n").unwrap();
    let recipe = format!(
        "[recipes.rotate-logs]\ndescription = \"Rotate the example logs\"\n\
         program = \"{}\"\nuser = \"recipe-logs\"\n",
        program.display()
    );
    let (status, said) = run_then_terminate(&config(dir.path(), &recipe));
    assert_eq!(status.code(), Some(0), "{status:?}: {said}");
    assert!(said.contains("stopping on a signal"), "{said}");
    assert!(said.contains("waiting for 0 running recipe(s)"), "{said}");
    assert!(
        said.trim_end().ends_with("shoephone-runner: stopped"),
        "{said}"
    );
}

#[test]
fn a_runner_with_no_recipes_is_ended_by_the_signal_as_before() {
    // Rollout rule 2: no handler is installed, so the system's own action
    // for the signal is what happens, as before this change.
    let dir = tempfile::tempdir().unwrap();
    let (status, said) = run_then_terminate(&config(dir.path(), ""));
    assert_eq!(status.signal(), Some(libc::SIGTERM), "{status:?}: {said}");
    assert_eq!(status.code(), None);
    assert!(!said.contains("stopping"), "{said}");
}
