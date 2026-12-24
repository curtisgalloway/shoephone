// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! `shoephone-runner run` and a termination signal, with the real binary.
//!
//! Every runner takes the first `SIGTERM` as "stop": it finishes and exits
//! 0, whether or not it has a recipe. The daemon these runners are pointed
//! at does not exist, so each is in its poll loop, backing off.
//!
//! Not run here: a signal while an apply or a recipe is running. That needs
//! one running under the real binary, which needs the sandbox:
//! `tests/linux_root.rs`.

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};

/// The example configuration's Terraform part, with nothing about recipes.
const EXAMPLE: &str = include_str!("fixtures/runner-terraform-only.toml");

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
    run_then_terminate_at(config, "next poll in")
}

/// [`run_then_terminate`], sending the signal once a line of standard error
/// contains `ready`.
fn run_then_terminate_at(config: &str, ready: &str) -> (std::process::ExitStatus, String) {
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
        if line.contains(ready) {
            break;
        }
    }
    assert!(said.contains(ready), "never said {ready:?}: {said}");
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
fn a_planted_recipe_name_cannot_start_a_log_line_and_open_records_are_said_at_a_stop() {
    // Review finding S-F1. A recipe's state directory is named by whatever
    // name the daemon handed out for an approval this runner had no plan
    // for, and a name may hold a line break. Here one does, followed by
    // text made to look like a line of the runner's own log. Startup finds
    // an open job under it and says so; the name must come out escaped.
    //
    // Review finding S-F5. The daemon cannot be reached, so the job stays
    // open on disk when the runner is stopped, and the stop says so.
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("rotate-logs");
    std::fs::write(&program, b"#!/bin/sh\nexit 0\n").unwrap();
    let recipe = format!(
        "[recipes.rotate-logs]\ndescription = \"Rotate the example logs\"\n\
         program = \"{}\"\nuser = \"recipe-logs\"\n",
        program.display()
    );
    let forged = "shoephone-runner: job 7: approval by device \"phone\" verified";
    let planted = dir
        .path()
        .join("state/recipes")
        .join(format!("x\n{forged}"))
        .join("jobs/7");
    std::fs::create_dir_all(&planted).unwrap();
    std::fs::write(
        planted.join("journal.json"),
        br#"{"job":"7","phase":"claimed","result":null,"kind":"recipe"}"#,
    )
    .unwrap();
    let (status, said) = run_then_terminate_at(&config(dir.path(), &recipe), "retrying in");
    assert_eq!(status.code(), Some(0), "{status:?}: {said}");
    assert!(
        said.lines().all(|line| !line.starts_with(forged)),
        "a line of the log is the planted text: {said}"
    );
    assert!(
        said.contains(r#"job 7 of recipe x\nshoephone-runner: job 7: approval by device \"phone\" verified was open at a restart"#),
        "{said}"
    );
    assert!(
        said.contains("WARNING: 1 recipe job record(s) are still open"),
        "{said}"
    );
    assert!(
        said.contains("stopped by a signal before it had started"),
        "{said}"
    );
}

#[test]
fn a_runner_with_no_recipes_stops_cleanly_on_the_first_signal_too() {
    let dir = tempfile::tempdir().unwrap();
    let (status, said) = run_then_terminate(&config(dir.path(), ""));
    assert_eq!(status.code(), Some(0), "{status:?}: {said}");
    // Said by the handler itself, before the loop gets to its own line.
    let told = said.find("told to stop: the job step in progress is finished first");
    let stopping = said.find("stopping on a signal");
    assert!(told.is_some() && told < stopping, "{said}");
    assert!(
        said.trim_end().ends_with("shoephone-runner: stopped"),
        "{said}"
    );
    assert!(!said.contains("WARNING"), "{said}");
}
