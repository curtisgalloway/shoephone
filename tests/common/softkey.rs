// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! A software authenticator for tests that need a real approval: `ring`
//! generates an ES256 key pair in the test and signs, and a small CBOR
//! encoder builds what the daemon's enrollment parses. The first half is a
//! copy of the one in `tests/webauthn.rs`, which keeps its own so that file
//! is unchanged; the second half enrolls a key with a running daemon and
//! approves a waiting request through the daemon's real ceremony.
//!
//! No key is stored anywhere: each test makes its own and drops it.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};
use shoephone::store::{EnrollCode, sha256_hex};
use ssh_key::sha2::{Digest, Sha256};

// ---------------------------------------------------------------------
// A minimal CBOR encoder. COSE keys and attestation objects only need
// unsigned/negative integers, byte strings, text strings, and maps, and the
// daemon's verifier looks values up by key rather than relying on encoding
// order, so this does not need to be canonical CBOR.
// ---------------------------------------------------------------------

pub enum Cbor {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Map(Vec<(Cbor, Cbor)>),
}

impl Cbor {
    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Cbor::Int(v) => encode_int(*v, out),
            Cbor::Bytes(b) => {
                encode_head(2, b.len() as u64, out);
                out.extend_from_slice(b);
            }
            Cbor::Text(s) => {
                encode_head(3, s.len() as u64, out);
                out.extend_from_slice(s.as_bytes());
            }
            Cbor::Map(entries) => {
                encode_head(5, entries.len() as u64, out);
                for (k, v) in entries {
                    k.encode(out);
                    v.encode(out);
                }
            }
        }
    }
}

fn encode_int(v: i64, out: &mut Vec<u8>) {
    if v >= 0 {
        encode_head(0, v as u64, out);
    } else {
        // CBOR negative integers encode -1-n as major type 1 with argument n.
        encode_head(1, (-1 - v) as u64, out);
    }
}

fn encode_head(major: u8, arg: u64, out: &mut Vec<u8>) {
    let m = major << 5;
    if arg < 24 {
        out.push(m | arg as u8);
    } else if arg <= 0xff {
        out.push(m | 24);
        out.push(arg as u8);
    } else if arg <= 0xffff {
        out.push(m | 25);
        out.extend_from_slice(&(arg as u16).to_be_bytes());
    } else if arg <= 0xffff_ffff {
        out.push(m | 26);
        out.extend_from_slice(&(arg as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&arg.to_be_bytes());
    }
}

// ---------------------------------------------------------------------
// A software security key: one ES256 keypair, a 16-byte credential id, and
// a signature counter. `register` produces the JSON `/api/enroll/finish`
// expects as `credential`; `assert*` produce what `/api/approve/finish`
// expects, with hooks to sign over the wrong origin or a chosen counter for
// the negative-path tests.
// ---------------------------------------------------------------------

pub struct SoftKey {
    pub key: EcdsaKeyPair,
    pub cred_id: Vec<u8>,
    pub counter: u32,
    pub rp_id: String,
    pub origin: String,
}

impl SoftKey {
    pub fn new(rp_id: &str, origin: &str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .expect("generate ES256 key");
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .expect("parse the key just generated");
        let mut cred_id = vec![0u8; 16];
        rng.fill(&mut cred_id).expect("random credential id");
        SoftKey {
            key,
            cred_id,
            counter: 0,
            rp_id: rp_id.to_owned(),
            origin: origin.to_owned(),
        }
    }

    fn client_data(&self, type_: &str, challenge_b64url: &str, origin: &str) -> Vec<u8> {
        format!(
            "{{\"type\":\"{type_}\",\"challenge\":\"{challenge_b64url}\",\"origin\":\"{origin}\",\"crossOrigin\":false}}"
        )
        .into_bytes()
    }

    fn cose_key(&self) -> Vec<u8> {
        let public = self.key.public_key().as_ref();
        // Uncompressed SEC1 point: 0x04 || x(32) || y(32).
        let x = public[1..33].to_vec();
        let y = public[33..65].to_vec();
        Cbor::Map(vec![
            (Cbor::Int(1), Cbor::Int(2)),  // kty: EC2
            (Cbor::Int(3), Cbor::Int(-7)), // alg: ES256
            (Cbor::Int(-1), Cbor::Int(1)), // crv: P-256
            (Cbor::Int(-2), Cbor::Bytes(x)),
            (Cbor::Int(-3), Cbor::Bytes(y)),
        ])
        .to_bytes()
    }

    fn attestation_object(&self, flags: u8) -> Vec<u8> {
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&sha256(self.rp_id.as_bytes()));
        auth_data.push(flags);
        auth_data.extend_from_slice(&self.counter.to_be_bytes());
        auth_data.extend_from_slice(&[0u8; 16]); // AAGUID: none
        auth_data.extend_from_slice(&(self.cred_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&self.cred_id);
        auth_data.extend_from_slice(&self.cose_key());

        Cbor::Map(vec![
            (Cbor::Text("fmt".to_owned()), Cbor::Text("none".to_owned())),
            (Cbor::Text("attStmt".to_owned()), Cbor::Map(Vec::new())),
            (Cbor::Text("authData".to_owned()), Cbor::Bytes(auth_data)),
        ])
        .to_bytes()
    }

    /// The JSON `/api/enroll/finish` expects as `credential`.
    pub fn register(&self, challenge_b64url: &str, flags: u8) -> serde_json::Value {
        let client_data = self.client_data("webauthn.create", challenge_b64url, &self.origin);
        let attestation_object = self.attestation_object(flags);
        let id = b64url(&self.cred_id);
        json!({
            "id": id,
            "rawId": id,
            "type": "public-key",
            "response": {
                "attestationObject": b64url(&attestation_object),
                "clientDataJSON": b64url(&client_data),
                "transports": ["internal"],
            },
            "extensions": {},
        })
    }

    /// A normal assertion: increments the counter, signs over this key's own
    /// origin.
    pub fn assert(
        &mut self,
        challenge_b64url: &str,
        flags: u8,
        user_handle_b64url: &str,
    ) -> serde_json::Value {
        self.counter += 1;
        let counter = self.counter;
        self.assert_as(
            challenge_b64url,
            flags,
            user_handle_b64url,
            &self.origin.clone(),
            counter,
        )
    }

    /// An assertion signed as if the client page were loaded from `origin`
    /// instead of this key's enrolled origin.
    pub fn assert_with_origin(
        &mut self,
        challenge_b64url: &str,
        flags: u8,
        user_handle_b64url: &str,
        origin: &str,
    ) -> serde_json::Value {
        self.counter += 1;
        let counter = self.counter;
        self.assert_as(challenge_b64url, flags, user_handle_b64url, origin, counter)
    }

    /// An assertion carrying an explicit signature counter, for the
    /// counter-regression test. Does not touch `self.counter`.
    pub fn assert_with_counter(
        &self,
        challenge_b64url: &str,
        flags: u8,
        user_handle_b64url: &str,
        counter: u32,
    ) -> serde_json::Value {
        self.assert_as(
            challenge_b64url,
            flags,
            user_handle_b64url,
            &self.origin,
            counter,
        )
    }

    pub fn assert_as(
        &self,
        challenge_b64url: &str,
        flags: u8,
        user_handle_b64url: &str,
        origin: &str,
        counter: u32,
    ) -> serde_json::Value {
        let client_data = self.client_data("webauthn.get", challenge_b64url, origin);
        let mut auth_data = Vec::with_capacity(32 + 1 + 4);
        auth_data.extend_from_slice(&sha256(self.rp_id.as_bytes()));
        auth_data.push(flags);
        auth_data.extend_from_slice(&counter.to_be_bytes());

        let mut signed = auth_data.clone();
        signed.extend_from_slice(&sha256(&client_data));
        let rng = SystemRandom::new();
        let signature = self.key.sign(&rng, &signed).expect("ring signature");

        let id = b64url(&self.cred_id);
        json!({
            "id": id,
            "rawId": id,
            "type": "public-key",
            "response": {
                "authenticatorData": b64url(&auth_data),
                "clientDataJSON": b64url(&client_data),
                "signature": b64url(signature.as_ref()),
                "userHandle": user_handle_b64url,
            },
            "extensions": {},
        })
    }
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

// ---------------------------------------------------------------------
// Against a running daemon. Blocking: call these from `blocking`.
// ---------------------------------------------------------------------

const ENROLL_CODE: &str = "TESTCODE";

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into()
}

fn post(url: &str, body: Value) -> (u16, Value) {
    let resp = agent().post(url).send_json(body).unwrap();
    let http = resp.status().as_u16();
    (
        http,
        resp.into_body().read_json::<Value>().unwrap_or(Value::Null),
    )
}

/// An enrolled software key and what its assertions need.
pub struct Enrolled {
    pub key: SoftKey,
    /// The user handle the daemon gave the device, base64url.
    pub user_handle: String,
    /// The device's own secret, as the app keeps it.
    pub secret: String,
}

/// Enrolls a fresh software key with the daemon at `base`, whose state
/// directory is `dir`, the way `shoephoned enroll` and a device would: the
/// code is written to the store as the console writes it, and the two
/// enrollment endpoints are driven for real. The relying party and origin
/// are the test daemon's (`localhost`, `http://localhost`).
pub fn enroll(dir: &Path, base: &str, device_name: &str) -> Enrolled {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    super::store(dir)
        .save_enroll_code(&EnrollCode {
            sha256: sha256_hex(ENROLL_CODE),
            device_name: device_name.to_owned(),
            expires_at: now + 600,
            failures: 0,
        })
        .unwrap();
    finish_enroll(base, ENROLL_CODE)
}

/// Enroll with a code that was opened some other way.
pub fn finish_enroll(base: &str, code: &str) -> Enrolled {
    let (http, ccr) = post(&format!("{base}/api/enroll/start"), json!({ "code": code }));
    assert_eq!(http, 200, "{ccr}");
    let key = SoftKey::new("localhost", "http://localhost");
    let challenge = ccr["publicKey"]["challenge"].as_str().unwrap().to_owned();
    let user_handle = ccr["publicKey"]["user"]["id"].as_str().unwrap().to_owned();
    // UP | UV | AT
    let credential = key.register(&challenge, 0x45);
    let (http, done) = post(
        &format!("{base}/api/enroll/finish"),
        json!({ "code": code, "credential": credential }),
    );
    assert_eq!(http, 200, "{done}");
    let secret = done["push_secret"].as_str().unwrap().to_owned();
    Enrolled {
        key,
        user_handle,
        secret,
    }
}

impl Enrolled {
    /// Starts the daemon's approval ceremony for request `id` and returns
    /// the challenge it asks the device to sign, base64url.
    pub fn challenge(&self, base: &str, id: u64) -> String {
        let (http, rcr) = post(&format!("{base}/api/approve/start"), json!({ "id": id }));
        assert_eq!(http, 200, "{rcr}");
        rcr["publicKey"]["challenge"].as_str().unwrap().to_owned()
    }

    /// Approves request `id` as the device would: the daemon's real
    /// ceremony, start to finish, with user presence and verification.
    pub fn approve(&mut self, base: &str, id: u64) {
        let challenge = self.challenge(base, id);
        let assertion = self.key.assert(&challenge, 0x05, &self.user_handle);
        let (http, done) = post(
            &format!("{base}/api/approve/finish"),
            json!({ "id": id, "credential": assertion }),
        );
        assert_eq!(http, 200, "{done}");
        assert_eq!(done["approved"], json!(id));
    }
}
