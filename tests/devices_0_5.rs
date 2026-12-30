// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! Devices enrolled by a daemon built on `webauthn-rs` 0.5.5 are still
//! devices to this one: their records load, are written back with the same
//! values, and approve.
//!
//! Both fixtures were written by `shoephoned` at commit `f5b2a08`.
//! `state-f5b2a08/devices.json` holds a key that was made in a test and
//! dropped, and has a signature counter above zero.
//! `devices-0.5.5.json` holds the public half of the key below, so that an
//! approval can be made with it. Do not regenerate either from a newer
//! build: that is what they guard against.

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

/// A test key and no one's: its private half is here on purpose (PKCS#8,
/// P-256).
const PRIVATE_KEY: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgj1lD9J5W2gkfK/y2\
/ODQd+u9tANRUYzWpZcc87zrf9ehRANCAAT3q8JkCyRm/COtoi3hwqfucB2tJz2oQPgCKsh4TcvbZDWnqZ8A6KAY85zPWN\
0ulKAL/p9O17Cxy9CtaatScs6S";
/// The credential id the fixture was enrolled with.
const CREDENTIAL_ID: &str = "PvwV3yFZAOV3POpwjDkg6g";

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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_enrolled_under_0_5_approves_a_request() {
    let dir = common::scratch("devices-0-5-approve");
    std::fs::copy(fixture("devices-0.5.5.json"), dir.join("devices.json")).unwrap();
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
    let mut expected = read_json(&fixture("devices-0.5.5.json"));
    expected[0]["key"]["cred"]["counter"] = json!(1);
    assert_eq!(read_json(&dir.join("devices.json")), expected);
}
