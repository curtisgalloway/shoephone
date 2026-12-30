// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! Devices enrolled by a daemon built on `webauthn-rs` 0.5.5 are still
//! devices to this one: their records load, are written back with the same
//! values, and approve.
//!
//! All the fixtures were written by `shoephoned` at commit `f5b2a08`.
//! `state-f5b2a08/devices.json` holds a key that was made in a test and
//! dropped, and has a signature counter above zero.
//! `devices-0.5.5.json` holds the public half of the key below, so that an
//! approval can be made with it.
//! `devices-0.5.5-certificates.json` holds both of those keys again, each
//! with a made-up attestation certificate put in its stored record before
//! that build read it and wrote it out. One certificate is ordinary. The
//! other has a serial number of 24 bytes, which 0.5.5 accepted and the newer
//! library refuses. Do not regenerate any of them from a newer build: that
//! is what they guard against.

mod common;

use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use common::softkey;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};
use serde_json::{Value, json};
use shoephone::ca::{UserCa, UserCaFiles as _};
use shoephone::file_storage::FileStorage;
use shoephone::store::parse_devices;

/// A test key and no one's: its private half is here on purpose (PKCS#8,
/// P-256).
const PRIVATE_KEY: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgj1lD9J5W2gkfK/y2\
/ODQd+u9tANRUYzWpZcc87zrf9ehRANCAAT3q8JkCyRm/COtoi3hwqfucB2tJz2oQPgCKsh4TcvbZDWnqZ8A6KAY85zPWN\
0ulKAL/p9O17Cxy9CtaatScs6S";
/// The credential id the fixture was enrolled with.
const CREDENTIAL_ID: &str = "PvwV3yFZAOV3POpwjDkg6g";
const CERTIFICATES: &str = "devices-0.5.5-certificates.json";
/// The device in [`CERTIFICATES`] whose certificate is refused. It is the key
/// above.
const LONG_SERIAL: &str = "made-up-long-serial";

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

#[test]
fn devices_enrolled_under_0_5_load_and_write_back_the_same() {
    for name in ["state-f5b2a08/devices.json", "devices-0.5.5.json"] {
        let dir = common::scratch("devices-0-5-write-back");
        let file = dir.join("devices.json");
        std::fs::copy(fixture(name), &file).unwrap();

        let storage = FileStorage::new(&dir);
        let devices = storage.load_devices().unwrap();
        assert_eq!(devices.len(), 1, "{name}");
        std::fs::remove_file(&file).unwrap();
        storage.save_devices(&devices).unwrap();

        assert_eq!(read_json(&file), read_json(&fixture(name)), "{name}");
    }
}

/// [`CERTIFICATES`] as this build writes it: the refused certificate is gone
/// and nothing else has changed.
fn certificates_rewritten() -> Value {
    let mut expected = read_json(&fixture(CERTIFICATES));
    assert_eq!(expected[1]["name"], LONG_SERIAL);
    expected[1]["key"]["cred"]["attestation"]["data"] = json!("None");
    expected
}

fn parse(json: &[u8]) -> (Result<usize, String>, Vec<String>) {
    let lines = std::cell::RefCell::new(Vec::new());
    let devices = parse_devices(json, &|line| lines.borrow_mut().push(line.to_owned()));
    let count = devices.map(|d| d.len()).map_err(|e| e.to_string());
    (count, lines.into_inner())
}

#[test]
fn a_certificate_the_newer_library_refuses_does_not_stop_the_load() {
    let dir = common::scratch("devices-0-5-certificates");
    let file = dir.join("devices.json");
    std::fs::copy(fixture(CERTIFICATES), &file).unwrap();
    let stored = std::fs::read(&file).unwrap();

    let storage = FileStorage::new(&dir);
    let devices = storage.load_devices().unwrap();
    assert_eq!(devices.len(), 2);
    assert_eq!(std::fs::read(&file).unwrap(), stored, "loading wrote");
    storage.save_devices(&devices).unwrap();
    assert_eq!(read_json(&file), certificates_rewritten());

    let (count, lines) = parse(&stored);
    assert_eq!(count, Ok(2));
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains(LONG_SERIAL), "{lines:?}");
}

#[test]
fn only_the_attestation_data_is_forgiven() {
    let mut records = read_json(&fixture("devices-0.5.5.json"));
    records[0]["key"]["cred"]["attestation"]["data"] = json!({ "Basic": ["AAAA"] });
    let broken = serde_json::to_string(&records).unwrap();
    let (count, lines) = parse(broken.as_bytes());
    assert_eq!(count, Ok(1));
    assert_eq!(lines.len(), 1, "{lines:?}");

    // Bad in another way as well: the error is the one the whole list gives,
    // and no line claims that a device was loaded.
    for also_bad in [
        broken.replace("\"enrolled_at\":", "\"enrolled_at\":\"then\",\"was\":"),
        broken.replace("\"name\":", "\"name\":\"twice\",\"name\":"),
        broken.replace("\"counter\":0", "\"counter\":-1"),
    ] {
        assert_ne!(also_bad, broken);
        let strict = serde_json::from_str::<Vec<shoephone::store::Device>>(&also_bad)
            .unwrap_err()
            .to_string();
        assert_eq!(parse(also_bad.as_bytes()), (Err(strict), Vec::new()));
    }
}

#[test]
fn the_console_reads_and_forgets_on_such_a_file() {
    let dir = common::scratch("devices-0-5-console");
    let file = dir.join("devices.json");
    std::fs::copy(fixture(CERTIFICATES), &file).unwrap();
    let config = dir.join("shoephoned.toml");
    std::fs::write(
        &config,
        format!(
            "listen = \"127.0.0.1:0\"\nstate_dir = {:?}\nca_key = {:?}\n\
             rp_id = \"localhost\"\nrp_origin = \"http://localhost\"\nrp_name = \"test\"\n\n\
             [principals]\nweb01 = \"agent-admin:web01\"\n",
            dir,
            dir.join("user_ca"),
        ),
    )
    .unwrap();
    let run = |args: &[&str]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_shoephoned"))
            .env("SHOEPHONED_ALLOW_TEST_HOOKS", "1")
            .arg("--config")
            .arg(&config)
            .args(args)
            .output()
            .unwrap();
        let said = String::from_utf8(out.stderr).unwrap() + &String::from_utf8(out.stdout).unwrap();
        assert!(out.status.success(), "{args:?}: {said}");
        said
    };
    let listed = run(&["devices"]);
    assert!(listed.contains("made-up-ordinary-certificate"), "{listed}");
    assert!(listed.contains(LONG_SERIAL), "{listed}");

    run(&["forget", "--name", "made-up-ordinary-certificate"]);
    let left = read_json(&file);
    assert_eq!(left, json!([certificates_rewritten()[1]]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_enrolled_under_0_5_approves_a_request() {
    approves(
        "devices-0.5.5.json",
        0,
        read_json(&fixture("devices-0.5.5.json")),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_whose_certificate_is_refused_approves_a_request() {
    approves(CERTIFICATES, 1, certificates_rewritten()).await;
}

/// The key above, loaded from `name`, approves; the file then reads as
/// `expected` with that record's counter moved on.
async fn approves(name: &str, record: usize, mut expected: Value) {
    let dir = common::scratch(&format!("devices-0-5-approve-{record}"));
    std::fs::copy(fixture(name), dir.join("devices.json")).unwrap();
    let ca_key = dir.join("user_ca");
    let ca = UserCa::generate("test CA").unwrap();
    ca.write_openssh_file(&ca_key).unwrap();
    let session = ca.public_key_line().unwrap().trim().to_owned();
    let config = common::test_config(&dir, &ca_key, None, &[], &[]);
    let (client, _daemon) = common::start_config(config).await;
    let base = client.base().to_owned();

    tokio::task::spawn_blocking(move || {
        let pkcs8 = STANDARD.decode(PRIVATE_KEY).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            &pkcs8,
            &SystemRandom::new(),
        )
        .unwrap();
        let mut device = softkey::Enrolled {
            key: softkey::SoftKey {
                key,
                cred_id: URL_SAFE_NO_PAD.decode(CREDENTIAL_ID).unwrap(),
                counter: 0,
                rp_id: "localhost".into(),
                origin: "http://localhost".into(),
            },
            user_handle: URL_SAFE_NO_PAD.encode([7; 16]),
            secret: String::new(),
        };
        let filed: Value = ureq::post(format!("{base}/api/request"))
            .send_json(json!({
                "host": "web01",
                "public_key": session,
                "requester": "laptop",
                "reason": "after the upgrade",
            }))
            .unwrap()
            .into_body()
            .read_json()
            .unwrap();
        // Asserts that the ceremony, start to finish, is accepted.
        device.approve(&base, filed["id"].as_u64().unwrap());
    })
    .await
    .unwrap();

    // The one change to the record is the signature counter.
    expected[record]["key"]["cred"]["counter"] = json!(1);
    assert_eq!(read_json(&dir.join("devices.json")), expected);
}
