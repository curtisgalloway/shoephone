// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The `check-config` verb, run as the operator would run it.

use std::io::BufRead;
use std::path::Path;
use std::process::Command;

use base64::Engine;
use ssh_key::{Algorithm, LineEnding, PrivateKey, rand_core::OsRng};

/// The example config as shipped, recipes included.
const FULL_EXAMPLE: &str = include_str!("../contrib/runner/shoephone-runner.toml.example");

/// The same config with nothing about recipes, which the tests build on.
const EXAMPLE: &str = include_str!("fixtures/runner-terraform-only.toml");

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

/// The comment in an export is the daemon's host talking. What the runner
/// prints is computed from the key it will check signatures with.
#[test]
fn the_runner_prints_each_listed_keys_own_fingerprint() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/approver-key-vectors.json")).unwrap();
    let key = |i: usize, member: &str| vectors["vectors"][i][member].as_str().unwrap().to_owned();
    let point: Vec<u8> = (0..130)
        .step_by(2)
        .map(|i| u8::from_str_radix(&key(0, "point_hex")[i..i + 2], 16).unwrap())
        .collect();
    let (own, other) = (key(0, "fingerprint"), key(1, "fingerprint"));

    let dir = tempfile::tempdir().unwrap();
    let signing = dir.path().join("runner.key");
    PrivateKey::random(&mut OsRng, Algorithm::Ed25519)
        .unwrap()
        .write_openssh_file(&signing, LineEnding::LF)
        .unwrap();
    let file = dir.path().join("r.toml");
    let text = EXAMPLE
        .lines()
        .map(|l| {
            let at = |name: &str| format!("{name} = \"{}\"", dir.path().join(name).display());
            match l.split_whitespace().next() {
                Some("key") => format!("key = \"{}\"", signing.display()),
                Some("state_dir") => at("state_dir"),
                Some("log_dir") => at("log_dir"),
                Some("daemon") => "daemon = \"http://127.0.0.1:1\"".to_string(),
                _ => l.to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(
        &file,
        format!(
            "{text}\n[approval]\nrp_id = \"approve.example.internal\"\n\
             origins = [\"https://approve.example.internal\"]\n\n\
             # fingerprint: {other}\n[approvers.testdevice]\ncredential_id = \"AQID\"\n\
             public_key = \"{}\"\n",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(point)
        ),
    )
    .unwrap();
    let path = file.to_str().unwrap();
    let line = format!("approver testdevice fingerprint {own}");

    let out = runner(&["--config", path, "check-config"]);
    let printed = String::from_utf8_lossy(&out.stdout);
    assert!(printed.lines().any(|l| l == line), "{out:?}");
    assert!(!printed.contains(&other), "{printed}");
    let out = runner(&["--config", path, "--json", "check-config"]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        v["approver_fingerprints"],
        serde_json::json!({ "testdevice": own })
    );

    // `run` says it before it first reaches the daemon.
    let mut child = Command::new(env!("CARGO_BIN_EXE_shoephone-runner"))
        .env("SHOEPHONE_RUNNER_ALLOW_TEST_HOOKS", "1")
        .args(["--config", path, "run"])
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let lines = std::io::BufReader::new(child.stderr.take().unwrap()).lines();
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for l in lines.map_while(Result::ok) {
            if send.send(l).is_err() {
                return;
            }
        }
    });
    let mut seen = Vec::new();
    while let Ok(l) = receive.recv_timeout(std::time::Duration::from_secs(20)) {
        let found = l.ends_with(&line);
        seen.push(l);
        if found {
            break;
        }
    }
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(seen.iter().any(|l| l.ends_with(&line)), "{seen:?}");
}

/// `run` and `check-config` load the file the same way, so what one refuses
/// the other does.
#[test]
fn a_required_terraform_check_with_no_approver_is_refused_by_both_verbs() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("r.toml");
    std::fs::write(
        &file,
        format!(
            "{EXAMPLE}\n[approval]\nrp_id = \"approve.example.internal\"\n\
             origins = [\"https://approve.example.internal\"]\nterraform = \"required\"\n"
        ),
    )
    .unwrap();
    for verb in ["check-config", "run"] {
        let out = runner(&["--config", file.to_str().unwrap(), verb]);
        assert!(!out.status.success(), "{verb}: {out:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("needs at least one [approvers]"),
            "{verb}: {err}"
        );
    }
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

/// The example config is what an operator copies, so it must load as
/// shipped: every key the documents name, the approval table, a plain
/// recipe and one with a source. Only the two program paths are pointed at
/// files that exist here, because `check-config` reads each program.
///
/// It ships with no approver, so that nobody who copies it lists a key
/// from a document: as shipped it loads and says that every recipe request
/// will be refused. With a table for a key made here, it loads clean.
#[test]
fn the_shipped_example_config_loads_with_its_recipes_and_no_approver() {
    const PROGRAMS: [&str; 2] = [
        "/usr/local/lib/shoephone-recipes/dns-record-delete",
        "/usr/local/lib/shoephone-recipes/deploy-site",
    ];
    let dir = tempfile::tempdir().unwrap();
    let mut text = FULL_EXAMPLE.to_string();
    for (n, program) in PROGRAMS.iter().enumerate() {
        let line = format!("program = \"{program}\"");
        assert_eq!(text.matches(&line).count(), 1, "{program}");
        let stand_in = dir.path().join(format!("program-{n}"));
        std::fs::write(&stand_in, b"#!/bin/sh\nexit 0\n").unwrap();
        text = text.replace(&line, &format!("program = \"{}\"", stand_in.display()));
    }
    // What the documents say the example shows.
    for wanted in [
        "\nmax_running_recipes = ",
        "\ngit = ",
        "\n[approval]\n",
        "\nsource = { remote = ",
    ] {
        assert!(text.contains(wanted), "the example lost {wanted:?}");
    }
    // No approver table is live in it, and no line of it holds a key: the
    // shape is shown in comments, with text that is not a key.
    let parsed: toml::Table = toml::from_str(FULL_EXAMPLE).unwrap();
    assert!(!parsed.contains_key("approvers"));
    for line in FULL_EXAMPLE.lines().filter(|l| l.contains("public_key")) {
        assert!(
            line.starts_with('#') && line.contains("<paste from"),
            "{line}"
        );
    }
    let file = dir.path().join("r.toml");
    std::fs::write(&file, &text).unwrap();
    let path = file.to_str().unwrap();

    let out = runner(&["--config", path, "--json", "check-config"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["projects"], serde_json::json!(["example"]));
    let names: Vec<&str> = v["recipes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["deploy-site", "dns-record-delete"]);
    assert_eq!(v["approvers"], serde_json::json!([]));
    assert_eq!(v["warnings"], serde_json::json!(["no_approver_keys"]));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("no [approvers]") && err.contains("EVERY RECIPE REQUEST WILL BE REFUSED"),
        "{err}"
    );

    // With one device listed, the key a pair made here and now, it loads
    // with nothing to say.
    let rng = ring::rand::SystemRandom::new();
    let alg = &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING;
    let pkcs8 = ring::signature::EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
    let pair = ring::signature::EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &rng).unwrap();
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let mut credential_id = [0u8; 16];
    ring::rand::SecureRandom::fill(&rng, &mut credential_id).unwrap();
    let approver = format!(
        "\n[approvers.testdevice]\ncredential_id = \"{}\"\npublic_key = \"{}\"\n",
        b64(&credential_id),
        b64(ring::signature::KeyPair::public_key(&pair).as_ref()),
    );
    std::fs::write(&file, text + &approver).unwrap();
    let out = runner(&["--config", path, "--json", "check-config"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(out.stderr.is_empty(), "{out:?}");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["approvers"], serde_json::json!(["testdevice"]));
    assert_eq!(v["warnings"], serde_json::json!([]));

    // As shipped, with programs that are not installed here, the
    // complaint is about a program file: every table parsed.
    let shipped = dir.path().join("shipped.toml");
    std::fs::write(&shipped, FULL_EXAMPLE).unwrap();
    let out = runner(&["--config", shipped.to_str().unwrap(), "check-config"]);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("recipe_program_unreadable"), "{err}");
}

/// The tests build on a Terraform-only copy of the example. It must stay
/// that: the shipped example with everything about recipes taken out.
#[test]
fn the_terraform_only_fixture_is_the_shipped_example_without_its_recipe_keys() {
    let mut shipped: toml::Table = toml::from_str(FULL_EXAMPLE).unwrap();
    for key in ["max_running_recipes", "git", "approval", "recipes"] {
        assert!(shipped.remove(key).is_some(), "the example lost {key}");
    }
    let fixture: toml::Table = toml::from_str(EXAMPLE).unwrap();
    assert_eq!(shipped, fixture);
}
