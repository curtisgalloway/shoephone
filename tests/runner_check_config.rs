// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The `check-config` verb, run as the operator would run it.

use std::path::Path;
use std::process::Command;

const EXAMPLE: &str = include_str!("../contrib/runner/shoephone-runner.toml.example");

fn runner(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_shoephone-runner"))
        .env("SHOEPHONE_RUNNER_ALLOW_TEST_HOOKS", "1")
        .args(args)
        .output()
        .unwrap()
}

/// The example config plus one recipe whose program is `program`.
fn with_recipe(program: &Path) -> String {
    format!(
        "{EXAMPLE}\n[recipes.rotate-logs]\ndescription = \"Rotate the example logs\"\n\
         program = \"{}\"\nargs = [\"--keep\", \"{{keep}}\"]\nuser = \"recipe-logs\"\n\n\
         [recipes.rotate-logs.params]\nkeep = {{ type = \"number\", integer = true, min = 1, max = 30 }}\n",
        program.display()
    )
}

#[test]
fn check_config_accepts_a_config_without_recipes() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("r.toml");
    std::fs::write(&file, EXAMPLE).unwrap();
    let file = file.to_str().unwrap();

    let out = runner(&["--config", file, "check-config"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "config ok: 1 projects, 0 recipes\n"
    );

    let out = runner(&["--config", file, "--json", "check-config"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["projects"], serde_json::json!(["example"]));
    assert_eq!(v["recipes"], serde_json::json!([]));
}

#[test]
fn check_config_prints_each_recipes_definition_digest() {
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("rotate-logs");
    std::fs::write(&program, b"#!/bin/sh\nexit 0\n").unwrap();
    let file = dir.path().join("r.toml");
    std::fs::write(&file, with_recipe(&program)).unwrap();
    let file = file.to_str().unwrap();

    let out = runner(&["--config", file, "check-config"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let text = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert_eq!(lines[0], "config ok: 1 projects, 1 recipes");
    let digest = lines[1]
        .strip_prefix("recipe rotate-logs definition ")
        .unwrap();
    assert_eq!(digest.len(), 64);

    let out = runner(&["--config", file, "--json", "check-config"]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["recipes"][0]["name"], "rotate-logs");
    assert_eq!(v["recipes"][0]["definition"], digest);

    // A changed program is a changed definition.
    std::fs::write(&program, b"#!/bin/sh\nexit 1\n").unwrap();
    let out = runner(&["--config", file, "check-config"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("recipe rotate-logs definition ") && !text.contains(digest));
}

#[test]
fn check_config_reports_recipe_errors_without_starting() {
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("rotate-logs");
    let file = dir.path().join("r.toml");
    let path = file.to_str().unwrap();

    // The program is missing.
    std::fs::write(&file, with_recipe(&program)).unwrap();
    let out = runner(&["--config", path, "check-config"]);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert!(out.stdout.is_empty());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("recipe rotate-logs") && err.contains("recipe_program_unreadable"),
        "{err}"
    );

    // The definition is wrong.
    std::fs::write(&program, b"x").unwrap();
    std::fs::write(&file, with_recipe(&program).replace("recipe-logs", "root")).unwrap();
    let out = runner(&["--config", path, "check-config"]);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("recipe rotate-logs: user"));

    // No config at all.
    let missing = dir.path().join("none.toml");
    let out = runner(&["--config", missing.to_str().unwrap(), "check-config"]);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
}

#[test]
fn check_config_says_when_recipes_have_no_approver_and_lists_the_ones_there_are() {
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("rotate-logs");
    std::fs::write(&program, b"#!/bin/sh\nexit 0\n").unwrap();
    let file = dir.path().join("r.toml");
    let path = file.to_str().unwrap();

    // Recipes and no approver: a working configuration for Terraform, so
    // the exit status is 0, and stderr says what will happen to a recipe.
    std::fs::write(&file, with_recipe(&program)).unwrap();
    let out = runner(&["--config", path, "--json", "check-config"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        err.lines()
            .filter(|l| l.starts_with("shoephone-runner: WARNING: "))
            .count(),
        3,
        "{err}"
    );
    assert!(
        err.contains("no [approvers]") && err.contains("EVERY RECIPE REQUEST WILL BE REFUSED"),
        "{err}"
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["approvers"], serde_json::json!([]));
    assert_eq!(v["warnings"], serde_json::json!(["no_approver_keys"]));

    // With a device listed there is nothing to say. The key is nobody's:
    // the P-256 base point, a well-known constant.
    let approver = "\n[approval]\nrp_id = \"approve.example.internal\"\n\
         origins = [\"https://approve.example.internal\"]\n\n\
         [approvers.1a2b3c4d]\ncredential_id = \"AQIDBAUGBwg\"\n\
         public_key = \"BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU\"\n"
        .to_string();
    std::fs::write(&file, with_recipe(&program) + &approver).unwrap();
    let out = runner(&["--config", path, "--json", "check-config"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(out.stderr.is_empty(), "{out:?}");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["approvers"], serde_json::json!(["1a2b3c4d"]));
    assert_eq!(v["warnings"], serde_json::json!([]));

    // A mistyped key is not a point on the curve, and stops the config
    // from loading at all.
    std::fs::write(
        &file,
        with_recipe(&program) + &approver.replace("BGsX0f", "BGsX0g"),
    )
    .unwrap();
    let out = runner(&["--config", path, "check-config"]);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("approver 1a2b3c4d"));

    // No recipes and no approvers: nothing is said (the first test above
    // checks stdout; this checks stderr stays empty).
    std::fs::write(&file, EXAMPLE).unwrap();
    let out = runner(&["--config", path, "check-config"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(out.stderr.is_empty(), "{out:?}");
}
