// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! `shoephoned remote` against the Worker, beside the console verbs on a
//! normal daemon's files that hold the same. Only `scripts/test-worker.sh`
//! can run this. It uses the object a request with no instance goes to.

#[path = "common/admin_cli.rs"]
mod admin_cli;
mod common;

use std::path::Path;

use admin_cli::{Ran, shoephoned};
use common::*;
use serde_json::{Value, json};
use shoephone::ca::{UserCa, UserCaFiles as _};
use shoephone::config::CallerConfig;
use shoephone::file_storage::FileStorage;
use ssh_key::rand_core::OsRng;
use ssh_key::{Algorithm, PrivateKey};

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into()
}

/// A test route of the one object.
fn hook(base: &str, method: &str, name: &str, body: Option<&Value>) -> (u16, String) {
    let url = format!("{base}/t/one/test/{name}");
    let reply = match (method, body) {
        ("GET", _) => agent().get(&url).call(),
        ("PUT", Some(body)) => agent().put(&url).send_json(body),
        (_, Some(body)) => agent().post(&url).send_json(body),
        (_, None) => agent().post(&url).send_empty(),
    };
    let reply = reply.unwrap();
    let status = reply.status().as_u16();
    (status, reply.into_body().read_to_string().unwrap())
}

/// What the object keeps under `name`, or nothing.
fn kept(base: &str, name: &str) -> Option<String> {
    let (status, body) = hook(base, "GET", &format!("doc/{name}"), None);
    (status == 200).then_some(body)
}

/// `text` without what may differ between the two: the program's name, the
/// code and its QR picture, the warning, and what a stopped daemon is told.
fn comparable(ran: &Ran, program: &str) -> (i32, Vec<String>, Vec<String>) {
    let lines = |text: &str| {
        text.replace(program, "shoephoned")
            .lines()
            .filter(|l| {
                !(l.is_empty()
                    || l.starts_with(['\u{2580}', '\u{2584}', '\u{2588}', ' '])
                    || l.contains("warning:")
                    || l.contains("told when the daemon starts")
                    || l.contains("start the daemon again"))
            })
            .map(str::to_owned)
            .collect()
    };
    (ran.status, lines(&ran.stdout), lines(&ran.stderr))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "run by scripts/test-worker.sh"]
async fn enroll_forget_and_untrust_match_the_console() {
    let worker = std::env::var("SHOEPHONE_TEST_WORKER").expect("set by scripts/test-worker.sh");
    let token = std::env::var("SHOEPHONE_TEST_ADMIN_TOKEN").expect("set by the script");
    let dir = scratch("admin-console");
    let ca_key = dir.join("user_ca");
    UserCa::generate("test CA")
        .unwrap()
        .write_openssh_file(&ca_key)
        .unwrap();
    let key = runner_key();
    let runners = [("runner-a", &key)];
    let mut config = test_config(&dir, &ca_key, None, &[("web", "runner-a")], &runners);
    let caller = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let caller = CallerConfig {
        public_key: caller.public_key().to_openssh().unwrap(),
    };
    config.callers = Some([("laptop".to_owned(), caller)].into());
    // A port nothing listens on, so that the console's `forget` runs.
    config.listen = "127.0.0.1:1".into();
    let text = toml::to_string(&config).unwrap();
    let config_file = dir.join("config.toml");
    std::fs::write(&config_file, &text).unwrap();

    blocking(move || {
        let wrong = format!("{token}x");
        let remote = |token: &str, args: &[&str]| {
            let mut all = vec!["remote", "--daemon", &worker];
            all.extend(args);
            shoephoned(&all, token)
        };
        let console = |args: &[&str]| {
            let mut all = vec!["--config", config_file.to_str().unwrap()];
            all.extend(args);
            shoephoned(&all, "")
        };
        let program = format!("shoephoned remote --daemon {worker} --token-file <file>");
        let same = |args: &[&str]| {
            let here = console(args);
            let there = remote(&token, args);
            assert_eq!(
                comparable(&there, &program),
                comparable(&here, "shoephoned"),
                "{args:?}: {}\n{}",
                there.stderr,
                here.stderr
            );
            there
        };

        // Before the object holds anything: a wrong token does not reach it,
        // which would answer that it is not configured.
        let ran = remote(&wrong, &["devices"]);
        assert_eq!(ran.status, 11, "{}", ran.stderr);
        assert!(ran.stderr.contains("bad_admin_token"), "{}", ran.stderr);
        assert!(!ran.stderr.contains(&token), "{}", ran.stderr);

        let setup = json!({
            "config": text,
            "ca_key": std::fs::read_to_string(&ca_key).unwrap(),
            "apns_key": null,
            "restart": false,
        });
        let (status, body) = hook(&worker, "POST", "setup", Some(&setup));
        assert_eq!(status, 200, "{body}");

        for args in [
            &["enroll", "--name", "phone"][..],
            &["forget", "--name", "x"],
        ] {
            assert_eq!(remote(&wrong, args).status, 11);
        }
        assert_eq!(kept(&worker, "enroll-code"), None);
        assert_eq!(hook(&worker, "GET", "ledger", None).1, "");

        same(&["devices"]);
        same(&["forget", "--name", "phone"]);
        same(&["untrust", "web"]);
        same(&["untrust", "web", "--json"]);

        // Two devices enrolled through the Worker, with codes from here. The
        // name of the second is taken by nothing yet.
        let mut enrolled = Vec::new();
        for name in ["phone", "key"] {
            let ran = remote(&token, &["enroll", "--name", name]);
            assert_eq!(ran.status, 0, "{}", ran.stderr);
            let code = ran.stdout.trim();
            assert_eq!(code.replace('-', "").len(), 26, "{code}");
            assert!(ran.stderr.contains('\u{2588}'), "a QR code: {}", ran.stderr);
            assert!(ran.stderr.contains("warning:"), "rp_origin is elsewhere");
            enrolled.push(softkey::finish_enroll(&worker, code));
        }
        // What the daemon in hand answers the first device.
        let as_phone = || {
            let reply = agent()
                .get(format!("{worker}/api/pending"))
                .header(
                    "shoephone-device",
                    softkey::b64url(&enrolled[0].key.cred_id),
                )
                .header("shoephone-device-secret", &enrolled[0].secret)
                .call()
                .unwrap();
            reply.status().as_u16()
        };
        assert_eq!(as_phone(), 200);
        // Give the console's files what the object holds.
        let devices = kept(&worker, "devices").expect("two devices");
        std::fs::write(dir.join("devices.json"), &devices).unwrap();
        console_devices_match(&dir);

        same(&["devices"]);
        same(&["devices", "--export-keys"]);
        same(&["enroll", "--name", "phone"]);
        same(&["forget", "--name", "nobody"]);

        let trusted = json!([{
            "project": "web", "digest": "d".repeat(64), "schema": "s".repeat(64),
            "job": 3, "at": 1_800_000_000u64,
        }]);
        let line = json!([{ "at": 1_800_000_000u64, "kind": "trusted", "host": "web", "id": 3 }]);
        assert_eq!(hook(&worker, "POST", "ledger", Some(&line)).0, 200);
        assert_eq!(hook(&worker, "PUT", "doc/trusted", Some(&trusted)).0, 200);
        std::fs::write(dir.join("trusted.json"), trusted.to_string()).unwrap();
        let ran = same(&["untrust", "web", "--json"]);
        assert_eq!(ran.status, 0, "{}", ran.stderr);
        assert_eq!(kept(&worker, "trusted").as_deref(), Some("[]"));

        // The very next request sees a removal.
        same(&["forget", "--name", "phone"]);
        assert_eq!(as_phone(), 401);
        let listed = remote(&token, &["devices"]);
        assert_eq!(listed.stdout.lines().count(), 1, "{}", listed.stdout);
        assert!(listed.stdout.contains("\tkey\t"), "{}", listed.stdout);
        same(&["forget", "--name", "key"]);
        same(&["devices"]);

        let (_, ledger) = hook(&worker, "GET", "ledger", None);
        let kinds: Vec<String> = ledger
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap()["kind"].clone())
            .map(|k| k.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(
            kinds,
            [
                "device_added",
                "device_added",
                "trusted",
                "untrusted",
                "device_removed",
                "device_removed"
            ]
        );
        // Sent at once, not left for the next call.
        assert!(matches!(
            kept(&worker, "announcements").as_deref(),
            None | Some("[]")
        ));
    })
    .await;
}

/// The console reads what was copied.
fn console_devices_match(dir: &Path) {
    let devices = FileStorage::new(dir).load_devices().unwrap();
    assert_eq!(devices.len(), 2);
}
