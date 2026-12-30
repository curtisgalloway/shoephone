// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The shared trust, apply and recipe scope vectors, checked against this daemon's
//! own derivation.
//!
//! Same contract as `tests/vectors.rs`: the approver app derives the same
//! challenges in Swift from a vendored copy of
//! `tests/fixtures/job-scope-vectors.json`, so a format change made on one
//! side only fails a suite.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use shoephone::scope::{
    Action, ApplyScope, BaselineStatus, Counts, RecipeScope, TrustScope, address_text, challenge_of,
};

#[derive(serde::Deserialize)]
struct Doc {
    address_texts: std::collections::BTreeMap<String, String>,
    vectors: Vec<Vector>,
}

#[derive(serde::Deserialize)]
struct Vector {
    name: String,
    kind: String,
    scope: serde_json::Value,
    nonce: String,
    bytes_to_sign: String,
    challenge_sha256_hex: String,
    challenge_base64url: String,
}

fn doc() -> Doc {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/job-scope-vectors.json"
    );
    let text = std::fs::read_to_string(path).expect("vector file");
    let doc: Doc = serde_json::from_str(&text).expect("vector json");
    assert!(doc.vectors.len() >= 7, "expected at least seven vectors");
    doc
}

fn s(v: &serde_json::Value, key: &str) -> String {
    v[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key}"))
        .to_string()
}

fn opt(v: &serde_json::Value, key: &str) -> Option<String> {
    v[key].as_str().map(str::to_string)
}

fn n(v: &serde_json::Value, key: &str) -> u32 {
    u32::try_from(v[key].as_u64().unwrap_or_else(|| panic!("{key}"))).expect("fits in u32")
}

fn b(v: &serde_json::Value, key: &str) -> bool {
    v[key].as_bool().unwrap_or_else(|| panic!("{key}"))
}

fn recipe_scope(sc: &serde_json::Value) -> RecipeScope {
    RecipeScope {
        recipe: s(sc, "recipe"),
        definition: s(sc, "definition"),
        args: s(sc, "args"),
        tree: opt(sc, "tree"),
        runner_nonce: s(sc, "runner_nonce"),
    }
}

fn bytes_of(v: &Vector) -> Vec<u8> {
    let sc = &v.scope;
    match v.kind.as_str() {
        "trust" => {
            let scope = TrustScope {
                project: s(sc, "project"),
                baseline: opt(sc, "baseline"),
                candidate: s(sc, "candidate"),
                diff: s(sc, "diff"),
                schema: s(sc, "schema"),
                policy_version: n(sc, "policy_version"),
                files_changed: n(sc, "files_changed"),
                lines_added: n(sc, "lines_added"),
                lines_removed: n(sc, "lines_removed"),
                schema_changed: b(sc, "schema_changed"),
                runner_nonce: opt(sc, "runner_nonce"),
            };
            assert!(scope.is_well_formed(), "{} is not well formed", v.name);
            scope
                .bytes_to_sign(&v.nonce)
                .expect("vector is well formed")
        }
        "apply" => {
            let scope = ApplyScope {
                project: s(sc, "project"),
                revision: s(sc, "revision"),
                schema: s(sc, "schema"),
                manifest: s(sc, "manifest"),
                baseline_manifest: opt(sc, "baseline_manifest"),
                baseline_status: match s(sc, "baseline_status").as_str() {
                    "none" => BaselineStatus::None,
                    "applied" => BaselineStatus::Applied,
                    "uncertain" => BaselineStatus::Uncertain,
                    other => panic!("unknown baseline_status {other}"),
                },
                plan: s(sc, "plan"),
                destructive: b(sc, "destructive"),
                counts: Counts {
                    create: n(&sc["counts"], "create"),
                    update: n(&sc["counts"], "update"),
                    replace: n(&sc["counts"], "replace"),
                    delete: n(&sc["counts"], "delete"),
                },
                addresses: s(sc, "addresses"),
            };
            assert!(scope.is_well_formed(), "{} is not well formed", v.name);
            scope
                .bytes_to_sign(&v.nonce)
                .expect("vector is well formed")
        }
        "recipe" => {
            let scope = recipe_scope(sc);
            assert!(scope.is_well_formed(), "{} is not well formed", v.name);
            scope
                .bytes_to_sign(&v.nonce)
                .expect("vector is well formed")
        }
        other => panic!("unknown kind {other}"),
    }
}

#[test]
fn every_job_vector_matches_this_daemons_derivation() {
    for v in doc().vectors {
        let bytes = bytes_of(&v);
        assert_eq!(
            String::from_utf8(bytes.clone()).unwrap(),
            v.bytes_to_sign,
            "bytes_to_sign disagree for {}",
            v.name
        );
        let challenge = challenge_of(&bytes);
        let hex: String = challenge.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, v.challenge_sha256_hex, "digest for {}", v.name);
        assert_eq!(
            URL_SAFE_NO_PAD.encode(challenge),
            v.challenge_base64url,
            "base64url challenge for {}",
            v.name
        );
    }
}

/// `trust-v2-vectors.json` is the app's file, byte for byte.
#[test]
fn every_trust_v2_vector_matches_this_daemons_derivation() {
    let d: Doc = serde_json::from_str(include_str!("fixtures/trust-v2-vectors.json")).unwrap();
    assert!(d.vectors.len() >= 3);
    for v in d.vectors {
        assert!(v.scope["runner_nonce"].is_string(), "{}", v.name);
        let bytes = bytes_of(&v);
        assert_eq!(
            String::from_utf8(bytes.clone()).unwrap(),
            v.bytes_to_sign,
            "{}",
            v.name
        );
        assert_eq!(
            URL_SAFE_NO_PAD.encode(challenge_of(&bytes)),
            v.challenge_base64url,
            "{}",
            v.name
        );
    }
}

#[test]
fn a_trust_runner_nonce_that_is_not_64_lowercase_hex_has_no_bytes_to_sign() {
    let mut scope = TrustScope {
        project: "web".into(),
        baseline: None,
        candidate: "c".repeat(64),
        diff: "d".repeat(64),
        schema: "5".repeat(64),
        policy_version: 1,
        files_changed: 1,
        lines_added: 1,
        lines_removed: 0,
        schema_changed: false,
        runner_nonce: Some("e".repeat(64)),
    };
    assert!(scope.bytes_to_sign("n").is_some());
    for bad in [
        String::new(),
        "e".repeat(63),
        "E".repeat(64),
        format!("{}\nnonce=x", "e".repeat(56)),
    ] {
        scope.runner_nonce = Some(bad.clone());
        assert_eq!(scope.bytes_to_sign("n"), None, "{bad:?}");
    }
}

#[test]
fn job_vectors_are_distinct() {
    let d = doc();
    let mut seen: Vec<&str> = d
        .vectors
        .iter()
        .map(|v| v.challenge_base64url.as_str())
        .collect();
    seen.sort_unstable();
    let before = seen.len();
    seen.dedup();
    assert_eq!(before, seen.len(), "two vectors share a challenge");
}

#[test]
fn recorded_address_digests_match_the_recorded_address_texts() {
    let d = doc();
    let first = address_text(&[
        (Action::Create, "aws_instance.web".into()),
        (Action::Update, "aws_security_group.web".into()),
    ])
    .unwrap();
    assert_eq!(first, d.address_texts["apply with baseline_status none"]);
    let second = address_text(&[
        (Action::Delete, "aws_instance.old".into()),
        (Action::Replace, "aws_db_instance.main".into()),
        (Action::Create, "aws_eip.web".into()),
    ])
    .unwrap();
    assert_eq!(second, d.address_texts["apply, uncertain and destructive"]);
    let third = address_text(&[(Action::Update, "aws_instance.web".into())]).unwrap();
    assert_eq!(third, d.address_texts["apply, applied baseline"]);
    for (text, name) in [
        (first, "apply with baseline_status none"),
        (second, "apply, uncertain and destructive"),
        (third, "apply with an applied baseline"),
    ] {
        let hex: String = challenge_of(text.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let v = d.vectors.iter().find(|v| v.name == name).unwrap();
        assert_eq!(hex, v.scope["addresses"].as_str().unwrap());
    }
}

#[test]
fn a_recipe_vector_with_a_malformed_field_has_no_bytes_to_sign() {
    let d = doc();
    let recipes: Vec<&Vector> = d.vectors.iter().filter(|v| v.kind == "recipe").collect();
    assert!(
        recipes.len() >= 2,
        "expected a recipe vector with and without a tree"
    );
    for v in recipes {
        let good = recipe_scope(&v.scope);
        assert!(good.bytes_to_sign(&v.nonce).is_some(), "{}", v.name);
        let mut bad = good.clone();
        bad.recipe = format!("{}\nargs=none", good.recipe);
        assert_eq!(bad.bytes_to_sign(&v.nonce), None, "{}: recipe", v.name);
        let mut bad = good.clone();
        bad.definition = good.definition.to_uppercase();
        assert_eq!(bad.bytes_to_sign(&v.nonce), None, "{}: definition", v.name);
        let mut bad = good.clone();
        bad.args = "abc".into();
        assert_eq!(bad.bytes_to_sign(&v.nonce), None, "{}: args", v.name);
        let mut bad = good.clone();
        bad.tree = Some("none".into());
        assert_eq!(bad.bytes_to_sign(&v.nonce), None, "{}: tree", v.name);
        let mut bad = good.clone();
        bad.runner_nonce = String::new();
        assert_eq!(
            bad.bytes_to_sign(&v.nonce),
            None,
            "{}: runner nonce",
            v.name
        );
    }
}
