// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! `shoephone-runner`: the host that holds Terraform credentials and polls
//! the daemon.
//!
//! Verbs: `run` (the poll loop), `review-worker <job-dir>` (the
//! credential-free review step), `diff-digest` (the operator's check of a
//! trust review), `check-config` (read and check the config, start nothing)
//! and `--skill`.

use std::path::Path;
use std::process::ExitCode;

use shoephone::exit::{Status, VERSION};
use shoephone::runner::approval::Approvers;
use shoephone::runner::config::RunnerConfig;
use shoephone::runner::recipe::Recipe;
use shoephone::runner::review::{WorkerError, diff_digest, review_worker};
use shoephone::runner::run;

/// The runner's own agent-facing document, compiled in so it cannot drift.
const RUNNER_DOC: &str = include_str!("../../RUNNER.md");

/// Where the deployed runner keeps its config; `--config` overrides it.
const DEFAULT_CONFIG: &str = "/etc/shoephone-runner/shoephone-runner.toml";

fn usage() -> Status {
    eprintln!(
        "usage: shoephone-runner [--config <file>] run\n       shoephone-runner [--config <file>] [--json] check-config\n       shoephone-runner review-worker <job-dir>\n       shoephone-runner [--json] diff-digest <baseline-digest|none> <baseline-checkout|-> <candidate-checkout> <project-path>\n       shoephone-runner --skill | --version\n\n--config defaults to {DEFAULT_CONFIG}"
    );
    Status::Usage
}

/// `diff-digest <baseline-digest|none> <baseline-checkout|-> <candidate-checkout>
/// <project-path>`: the operator's check of a trust review's digests.
fn diff_digest_verb(
    baseline_digest: &str,
    baseline: &str,
    candidate: &str,
    project_path: &str,
    json: bool,
) -> Status {
    let digest = (baseline_digest != "none").then_some(baseline_digest);
    let dir = (baseline != "-").then(|| Path::new(baseline));
    match diff_digest(digest, dir, Path::new(candidate), project_path) {
        Ok((cand, diff)) => {
            if json {
                println!("{}", serde_json::json!({"candidate": cand, "diff": diff}));
            } else {
                println!("candidate {cand}");
                println!("diff {diff}");
            }
            Status::Ok
        }
        Err(f) => {
            eprintln!(
                "shoephone-runner: {}{}",
                f.category,
                f.detail.map(|d| format!(": {d}")).unwrap_or_default()
            );
            Status::Permanent
        }
    }
}

/// `check-config`: reads the config as `run` would and stops. For each
/// recipe it also reads the program file and prints the definition digest an
/// approver would sign today, and for each listed approver the fingerprint of
/// its key. It contacts nothing and resolves no secret.
/// With recipes and no approver listed it says, on stderr, that every recipe
/// will be refused; that is a working configuration for Terraform, so the
/// exit status stays 0.
fn check_config_verb(config: &str, json: bool) -> Status {
    let cfg = match RunnerConfig::from_file(Path::new(config)) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("shoephone-runner: {e}");
            return Status::Precondition;
        }
    };
    let mut recipes = Vec::new();
    let mut failed = false;
    for (name, raw) in &cfg.recipes {
        let digest = Recipe::new(name, raw).and_then(|r| {
            r.definition_digest().map_err(|f| {
                format!(
                    "recipe {name}: {}: program {:?}",
                    f.category,
                    r.program().display()
                )
            })
        });
        match digest {
            Ok(d) => recipes.push((name, d)),
            Err(e) => {
                eprintln!("shoephone-runner: {e}");
                failed = true;
            }
        }
    }
    if failed {
        return Status::Precondition;
    }
    // From the keys as configured, never from a comment beside them.
    let approvers = match Approvers::from_config(cfg.approval.as_ref(), &cfg.approvers) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("shoephone-runner: {e}");
            return Status::Precondition;
        }
    };
    let fingerprints = approvers.fingerprints();
    let no_approver = !recipes.is_empty() && cfg.approvers.is_empty();
    if no_approver {
        eprintln!(
            "shoephone-runner: WARNING: {} recipes are configured and no [approvers] table lists \
             a device.\n\
             shoephone-runner: WARNING: EVERY RECIPE REQUEST WILL BE REFUSED (no_approver_keys). \
             Terraform projects are served as usual.\n\
             shoephone-runner: WARNING: add [approval] and the [approvers.<handle>] tables that \
             `shoephoned devices --export-keys` prints before starting this runner.",
            recipes.len()
        );
    }
    if json {
        println!(
            "{}",
            serde_json::json!({
                "projects": cfg.projects.keys().collect::<Vec<_>>(),
                "recipes": recipes
                    .iter()
                    .map(|(name, d)| serde_json::json!({"name": name, "definition": d}))
                    .collect::<Vec<_>>(),
                "approvers": cfg.approvers.keys().collect::<Vec<_>>(),
                "approver_fingerprints": fingerprints
                    .iter()
                    .map(|(handle, f)| (handle.to_string(), f.clone()))
                    .collect::<std::collections::BTreeMap<_, _>>(),
                "warnings": if no_approver {
                    vec!["no_approver_keys"]
                } else {
                    Vec::new()
                },
            })
        );
    } else {
        println!(
            "config ok: {} projects, {} recipes",
            cfg.projects.len(),
            recipes.len()
        );
        for (name, d) in &recipes {
            println!("recipe {name} definition {d}");
        }
        for (handle, fingerprint) in &fingerprints {
            println!("approver {handle} fingerprint {fingerprint}");
        }
    }
    Status::Ok
}

/// Set only by this repository's integration tests.
const ALLOW_TEST_HOOKS: &str = "SHOEPHONE_RUNNER_ALLOW_TEST_HOOKS";

/// A build with `test-hooks` can run Terraform without the sandbox, so it
/// refuses to start unless the integration tests say otherwise.
fn test_hooks_refusal() -> Option<Status> {
    let allowed = std::env::var_os(ALLOW_TEST_HOOKS).is_some_and(|v| v == "1");
    if cfg!(feature = "test-hooks") && !allowed {
        eprintln!(
            "shoephone-runner: this build has the test-hooks feature, which can run Terraform \
             outside the sandbox; refusing to start. Build without --features test-hooks."
        );
        return Some(Status::Precondition);
    }
    None
}

fn main() -> ExitCode {
    if let Some(status) = test_hooks_refusal() {
        return status.into();
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    dispatch(&args)
}

fn dispatch(args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "--skill") {
        print!("{}", RUNNER_DOC.replace("{{VERSION}}", VERSION));
        return Status::Ok.into();
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("shoephone-runner {VERSION}");
        return Status::Ok.into();
    }
    let json = args.iter().any(|a| a == "--json");
    let args: Vec<String> = args.iter().filter(|a| *a != "--json").cloned().collect();
    let args = args.as_slice();
    let mut config = DEFAULT_CONFIG.to_string();
    let mut rest: Vec<&str> = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--config" {
            match it.next().filter(|v| !v.starts_with("--")) {
                Some(v) => config = v.clone(),
                None => {
                    eprintln!("--config needs a value");
                    return usage().into();
                }
            }
        } else {
            rest.push(a);
        }
    }
    match rest.as_slice() {
        ["run"] => match RunnerConfig::from_file(Path::new(&config)) {
            Ok(cfg) => run::run(cfg),
            Err(e) => {
                eprintln!("shoephone-runner: {e}");
                Status::Precondition.into()
            }
        },
        ["check-config"] => check_config_verb(&config, json).into(),
        ["review-worker", job_dir] => review_worker_verb(job_dir).into(),
        [
            "diff-digest",
            baseline_digest,
            baseline,
            candidate,
            project_path,
        ] => diff_digest_verb(baseline_digest, baseline, candidate, project_path, json).into(),
        _ => usage().into(),
    }
}

/// `review-worker <job-dir>`, which `run` starts as `review_user`.
fn review_worker_verb(job_dir: &str) -> Status {
    match review_worker(Path::new(job_dir)) {
        Ok(()) => Status::Ok,
        Err(WorkerError::Refused(f)) => {
            eprintln!("shoephone-runner: review refused: {}", f.category);
            Status::Permanent
        }
        Err(WorkerError::Request(e)) => {
            eprintln!("shoephone-runner: {e}");
            Status::Precondition
        }
    }
}
