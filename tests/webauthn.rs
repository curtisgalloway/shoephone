// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! Drives the daemon's real WebAuthn enrollment and approval endpoints with a
//! software authenticator: `ring` generates the ES256 keypair and signs, and
//! a small hand-rolled CBOR encoder builds the attestation object and COSE
//! key that the daemon's `webauthn-rs` verifier parses.
//!
//! Enrollment has no HTTP endpoint that mints a code (the console does), so
//! each test writes an [`EnrollCode`] straight into the [`Store`] the way
//! `shoephoned enroll` would, then drives `/api/enroll/start` and
//! `/api/enroll/finish` for real.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::json;
use ssh_key::sha2::{Digest, Sha256};

use shoephone::api::{
    ApproverState, AttestBody, AttestField, AttestStatus, ErrorReply, RequestBody, RequestState,
    StatusReply,
};
use shoephone::ca::{UserCa, UserCaFiles as _};
use shoephone::client::Client;
use shoephone::config::RecipeConfig;
use shoephone::config::{AttestServiceConfig, Config, PolicyConfig};
use shoephone::session::Session;
use shoephone::store::{EnrollCode, Store, sha256_hex};
use webauthn_rs::prelude::{CreationChallengeResponse, RequestChallengeResponse};

// ---------------------------------------------------------------------
// A minimal CBOR encoder. COSE keys and attestation objects only need
// unsigned/negative integers, byte strings, text strings, and maps, and the
// daemon's verifier looks values up by key rather than relying on encoding
// order, so this does not need to be canonical CBOR.
// ---------------------------------------------------------------------

enum Cbor {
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

struct SoftKey {
    key: EcdsaKeyPair,
    cred_id: Vec<u8>,
    counter: u32,
    rp_id: String,
    origin: String,
}

impl SoftKey {
    fn new(rp_id: &str, origin: &str) -> Self {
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
    fn register(&self, challenge_b64url: &str, flags: u8) -> serde_json::Value {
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
    fn assert(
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
    fn assert_with_origin(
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
    fn assert_with_counter(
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

    fn assert_as(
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

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before the epoch")
        .as_secs()
}

// ---------------------------------------------------------------------
// Daemon plumbing, copied from tests/loop.rs (not imported: integration
// test binaries are separate crates).
// ---------------------------------------------------------------------

fn scratch(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("shoephone-webauthn-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn start(dir: &Path) -> (Client, common::Running) {
    start_with(dir, PolicyConfig::default()).await
}

async fn start_with(dir: &Path, policy: PolicyConfig) -> (Client, common::Running) {
    let ca_key = dir.join("user_ca");
    UserCa::generate("test CA")
        .unwrap()
        .write_openssh_file(&ca_key)
        .unwrap();
    let mut principals = BTreeMap::new();
    principals.insert("web01".to_owned(), "agent-admin:web01".to_owned());
    let config = Config {
        listen: "127.0.0.1:0".into(),
        state_dir: dir.to_path_buf(),
        ca_key,
        rp_id: "localhost".into(),
        rp_origin: "http://localhost".into(),
        rp_name: "test".into(),
        principals,
        policy,
        notify: None,
        allow_synced_credentials: false,
        apns: None,
        access: None,
        callers: None,
        runners: Default::default(),
        projects: Default::default(),
        attest: [(
            "board".to_owned(),
            AttestServiceConfig {
                description: "Board admin action".into(),
            },
        )]
        .into(),
        recipes: Default::default(),
    };
    common::start_config(config).await
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

fn test_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into()
}

/// Assert a 200 and decode the body as `T`, panicking with the raw body on
/// any other status so a positive-path failure shows the daemon's own
/// explanation rather than a generic deserialization error.
fn expect_ok<T: serde::de::DeserializeOwned>(mut resp: ureq::http::Response<ureq::Body>) -> T {
    let status = resp.status();
    if status != 200 {
        let text = resp.body_mut().read_to_string().unwrap_or_default();
        panic!("expected 200, got {status}: {text}");
    }
    resp.body_mut().read_json().expect("valid JSON body")
}

/// Assert an exact status and error `code`, per the house rule that a
/// negative case checks the machine-readable code, not just the HTTP status.
fn expect_error(
    mut resp: ureq::http::Response<ureq::Body>,
    want_status: u16,
    want_code: &str,
) -> ErrorReply {
    let status = resp.status().as_u16();
    let body: ErrorReply = resp.body_mut().read_json().expect("valid JSON error body");
    assert_eq!(status, want_status, "{body:?}");
    assert_eq!(body.code, want_code, "{body:?}");
    body
}

// ---------------------------------------------------------------------
// Enrollment. The daemon has no HTTP endpoint that mints a code (the
// console's `shoephoned enroll` does), so tests write the code straight into
// the store, the way the console would.
// ---------------------------------------------------------------------

const ENROLL_CODE: &str = "TESTCODE";

fn enroll_start(
    dir: &Path,
    base: &str,
    agent: &ureq::Agent,
    device_name: &str,
) -> (SoftKey, CreationChallengeResponse) {
    common::store(dir)
        .save_enroll_code(&EnrollCode {
            sha256: sha256_hex(ENROLL_CODE),
            device_name: device_name.to_owned(),
            expires_at: now_unix() + 600,
            failures: 0,
        })
        .expect("write the enrollment code the console would have written");
    let resp = agent
        .post(format!("{base}/api/enroll/start"))
        .send_json(json!({ "code": ENROLL_CODE }))
        .unwrap();
    let ccr: CreationChallengeResponse = expect_ok(resp);
    (SoftKey::new("localhost", "http://localhost"), ccr)
}

/// Enroll one device end to end. Returns the software key, the enrolled
/// user handle (base64url, for later assertions' `userHandle`), and the
/// one-time push secret `/api/enroll/finish` hands back.
fn enroll(
    dir: &Path,
    base: &str,
    agent: &ureq::Agent,
    device_name: &str,
) -> (SoftKey, String, String) {
    let (key, ccr) = enroll_start(dir, base, agent, device_name);
    let challenge_b64 = b64url(ccr.public_key.challenge.as_slice());
    let user_handle_b64 = b64url(ccr.public_key.user.id.as_slice());
    let credential = key.register(&challenge_b64, 0x45); // UP | UV | AT
    let resp = agent
        .post(format!("{base}/api/enroll/finish"))
        .send_json(json!({ "code": ENROLL_CODE, "credential": credential }))
        .unwrap();
    let body: serde_json::Value = expect_ok(resp);
    let push_secret = body["push_secret"]
        .as_str()
        .expect("enroll/finish returns push_secret")
        .to_owned();
    (key, user_handle_b64, push_secret)
}

fn request_body(session_key: &str, reason: &str) -> RequestBody {
    RequestBody {
        host: "web01".into(),
        public_key: session_key.to_owned(),
        requester: "agent".into(),
        reason: reason.into(),
        context: None,
        window_minutes: None,
    }
}

// ---------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enroll_approve_issue_with_a_real_assertion() {
    let dir = scratch("enroll-approve-issue");
    let (client, _daemon) = start(&dir).await;
    let client = Arc::new(client);
    let base = client.base().to_owned();
    let agent = test_agent();

    let (mut key, user_handle_b64, push_secret) = enroll(&dir, &base, &agent, "test-phone");

    let session = Session::new(dir.join("session"));
    let session_key = session.public_key().unwrap();

    let c = client.clone();
    let body = request_body(&session_key, "webauthn test: full approval");
    let reply = blocking(move || c.request(&body)).await.unwrap();

    let resp = agent.get(format!("{base}/api/pending")).call().unwrap();
    let state: ApproverState = expect_ok(resp);
    let pending = state.pending.expect("the request just filed is pending");
    // The daemon stores the canonical form of the requested key (no
    // trailing comment), not the raw line the CLI sent.
    let canonical_session_key = shoephone::ca::canonical_public_key(&session_key).unwrap();
    assert_eq!(pending.public_key, canonical_session_key);
    assert_eq!(pending.nonce.len(), 64);
    assert!(
        pending
            .nonce
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "nonce is not lowercase hex: {}",
        pending.nonce
    );

    let resp = agent
        .post(format!("{base}/api/approve/start"))
        .send_json(json!({ "id": reply.id }))
        .unwrap();
    let rcr: RequestChallengeResponse = expect_ok(resp);

    // The scope-binding property: the challenge the approver is asked to
    // sign is SHA-256 of the exact enforced-scope string, built here from
    // the pending view's own fields rather than by calling back into the
    // daemon's own bytes_to_sign/bound_challenge helpers.
    let expected_bytes = format!(
        "shoephone-scope-v1\nhost={}\nprincipal={}\nkey={}\nends_at={}\nnonce={}\n",
        pending.host, pending.principal, pending.public_key, pending.ends_at, pending.nonce
    );
    let expected_challenge = b64url(&sha256(expected_bytes.as_bytes()));
    assert_eq!(
        b64url(rcr.public_key.challenge.as_slice()),
        expected_challenge
    );

    assert_eq!(rcr.public_key.allow_credentials.len(), 1);
    assert_eq!(
        rcr.public_key.allow_credentials[0].id.as_slice(),
        key.cred_id.as_slice()
    );

    let challenge_b64 = b64url(rcr.public_key.challenge.as_slice());
    let assertion = key.assert(&challenge_b64, 0x05, &user_handle_b64); // UP | UV

    let resp = agent
        .post(format!("{base}/api/approve/finish"))
        .send_json(json!({ "id": reply.id, "credential": assertion }))
        .unwrap();
    let body: serde_json::Value = expect_ok(resp);
    assert_eq!(body["approved"], reply.id);

    let c = client.clone();
    let id = reply.id;
    match blocking(move || c.poll(id)).await.unwrap() {
        RequestState::Approved { .. } => {}
        other => panic!("expected an approved window, got {other:?}"),
    }

    let c = client.clone();
    let session_key_for_issue = session_key.clone();
    let issued = blocking(move || c.issue("web01", &session_key_for_issue))
        .await
        .unwrap();
    assert!(!issued.certificate.is_empty());

    let resp = agent
        .post(format!("{base}/api/push/register"))
        .send_json(json!({
            "credential_id": b64url(&key.cred_id),
            "token": "00ff",
            "secret": push_secret,
            "kinds": ["request_waiting"],
        }))
        .unwrap();
    let _: serde_json::Value = expect_ok(resp);

    let resp = agent
        .post(format!("{base}/api/push/register"))
        .send_json(json!({
            "credential_id": b64url(&key.cred_id),
            "token": "00ff",
            "secret": "0000",
            "kinds": ["request_waiting"],
        }))
        .unwrap();
    expect_error(resp, 403, "bad_secret");

    let activity = |body: serde_json::Value| {
        agent
            .post(format!("{base}/api/push/activity"))
            .send_json(body)
            .unwrap()
    };
    let good = json!({
        "credential_id": b64url(&key.cred_id),
        "secret": push_secret,
        "window_id": reply.id,
        "token": "AB12",
    });
    let with = |field: &str, value: serde_json::Value| {
        let mut b = good.clone();
        b[field] = value;
        b
    };
    expect_error(activity(with("secret", json!("0000"))), 403, "bad_secret");
    expect_error(
        activity(with("credential_id", json!(b64url(b"not-enrolled")))),
        403,
        "unknown_device",
    );
    expect_error(
        activity(with("window_id", json!(reply.id + 1000))),
        404,
        "unknown_window",
    );
    expect_error(activity(with("token", json!("not hex"))), 400, "bad_token");
    let body: serde_json::Value = expect_ok(activity(good.clone()));
    assert_eq!(body["registered"], reply.id);
    let body: serde_json::Value = expect_ok(activity(with("token", json!("cd34"))));
    assert_eq!(body["registered"], reply.id, "a rotated token re-registers");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_assertion_over_the_wrong_origin_is_rejected() {
    let dir = scratch("wrong-origin");
    let (client, _daemon) = start(&dir).await;
    let client = Arc::new(client);
    let base = client.base().to_owned();
    let agent = test_agent();

    let (mut key, user_handle_b64, _push_secret) = enroll(&dir, &base, &agent, "test-phone");

    let session = Session::new(dir.join("session"));
    let session_key = session.public_key().unwrap();

    let c = client.clone();
    let body = request_body(&session_key, "webauthn test: wrong origin");
    let reply = blocking(move || c.request(&body)).await.unwrap();

    let resp = agent
        .post(format!("{base}/api/approve/start"))
        .send_json(json!({ "id": reply.id }))
        .unwrap();
    let rcr: RequestChallengeResponse = expect_ok(resp);
    let challenge_b64 = b64url(rcr.public_key.challenge.as_slice());

    let bad_assertion = key.assert_with_origin(
        &challenge_b64,
        0x05,
        &user_handle_b64,
        "https://evil.example",
    );
    let resp = agent
        .post(format!("{base}/api/approve/finish"))
        .send_json(json!({ "id": reply.id, "credential": bad_assertion }))
        .unwrap();
    expect_error(resp, 403, "assertion_rejected");

    let c = client.clone();
    let id = reply.id;
    assert_eq!(
        blocking(move || c.poll(id)).await.unwrap(),
        RequestState::Pending,
        "a failed ceremony must not consume the request"
    );

    // A ceremony started again (the failed finish left the first one open)
    // with a correctly signed assertion succeeds.
    let resp = agent
        .post(format!("{base}/api/approve/start"))
        .send_json(json!({ "id": reply.id }))
        .unwrap();
    let rcr: RequestChallengeResponse = expect_ok(resp);
    let challenge_b64 = b64url(rcr.public_key.challenge.as_slice());
    let good_assertion = key.assert(&challenge_b64, 0x05, &user_handle_b64);
    let resp = agent
        .post(format!("{base}/api/approve/finish"))
        .send_json(json!({ "id": reply.id, "credential": good_assertion }))
        .unwrap();
    let body: serde_json::Value = expect_ok(resp);
    assert_eq!(body["approved"], reply.id);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_assertion_over_a_different_challenge_is_rejected() {
    let dir = scratch("wrong-challenge");
    let (client, _daemon) = start(&dir).await;
    let client = Arc::new(client);
    let base = client.base().to_owned();
    let agent = test_agent();

    let (mut key, user_handle_b64, _push_secret) = enroll(&dir, &base, &agent, "test-phone");

    let session = Session::new(dir.join("session"));
    let session_key = session.public_key().unwrap();

    let c = client.clone();
    let body = request_body(&session_key, "webauthn test: wrong challenge");
    let reply = blocking(move || c.request(&body)).await.unwrap();

    let resp = agent
        .post(format!("{base}/api/approve/start"))
        .send_json(json!({ "id": reply.id }))
        .unwrap();
    let _rcr: RequestChallengeResponse = expect_ok(resp);

    let wrong_challenge = b64url(&[7u8; 32]);
    let bad_assertion = key.assert(&wrong_challenge, 0x05, &user_handle_b64);
    let resp = agent
        .post(format!("{base}/api/approve/finish"))
        .send_json(json!({ "id": reply.id, "credential": bad_assertion }))
        .unwrap();
    expect_error(resp, 403, "assertion_rejected");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_assertion_cannot_be_replayed() {
    let dir = scratch("replay");
    let (client, _daemon) = start(&dir).await;
    let client = Arc::new(client);
    let base = client.base().to_owned();
    let agent = test_agent();

    let (mut key, user_handle_b64, _push_secret) = enroll(&dir, &base, &agent, "test-phone");

    let session = Session::new(dir.join("session"));
    let session_key = session.public_key().unwrap();

    let c = client.clone();
    let body = request_body(&session_key, "webauthn test: replay");
    let reply = blocking(move || c.request(&body)).await.unwrap();

    let resp = agent
        .post(format!("{base}/api/approve/start"))
        .send_json(json!({ "id": reply.id }))
        .unwrap();
    let rcr: RequestChallengeResponse = expect_ok(resp);
    let challenge_b64 = b64url(rcr.public_key.challenge.as_slice());
    let assertion = key.assert(&challenge_b64, 0x05, &user_handle_b64);
    let finish_body = json!({ "id": reply.id, "credential": assertion });

    let resp = agent
        .post(format!("{base}/api/approve/finish"))
        .send_json(finish_body.clone())
        .unwrap();
    let body: serde_json::Value = expect_ok(resp);
    assert_eq!(body["approved"], reply.id);

    // Replaying the identical finish body: the ceremony state was consumed
    // by the call whose assertion verified.
    let resp = agent
        .post(format!("{base}/api/approve/finish"))
        .send_json(finish_body)
        .unwrap();
    expect_error(resp, 409, "no_ceremony");

    // The request itself is gone too (it became a window), so starting a
    // ceremony for it again finds nothing to approve.
    let resp = agent
        .post(format!("{base}/api/approve/start"))
        .send_json(json!({ "id": reply.id }))
        .unwrap();
    expect_error(resp, 404, "no_such_request");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn user_presence_is_required() {
    let dir = scratch("no-up");
    let (client, _daemon) = start(&dir).await;
    let client = Arc::new(client);
    let base = client.base().to_owned();
    let agent = test_agent();

    let (mut key, user_handle_b64, _push_secret) = enroll(&dir, &base, &agent, "test-phone");

    let session = Session::new(dir.join("session"));
    let session_key = session.public_key().unwrap();

    let c = client.clone();
    let body = request_body(&session_key, "webauthn test: no user presence");
    let reply = blocking(move || c.request(&body)).await.unwrap();

    let resp = agent
        .post(format!("{base}/api/approve/start"))
        .send_json(json!({ "id": reply.id }))
        .unwrap();
    let rcr: RequestChallengeResponse = expect_ok(resp);
    let challenge_b64 = b64url(rcr.public_key.challenge.as_slice());

    let assertion = key.assert(&challenge_b64, 0x04, &user_handle_b64); // UV only, no UP
    let resp = agent
        .post(format!("{base}/api/approve/finish"))
        .send_json(json!({ "id": reply.id, "credential": assertion }))
        .unwrap();
    expect_error(resp, 403, "assertion_rejected");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_backup_eligible_credential_cannot_enroll() {
    let dir = scratch("synced-cred");
    let (client, _daemon) = start(&dir).await;
    let client = Arc::new(client);
    let base = client.base().to_owned();
    let agent = test_agent();

    let (key, ccr) = enroll_start(&dir, &base, &agent, "synced-phone");
    let challenge_b64 = b64url(ccr.public_key.challenge.as_slice());
    let credential = key.register(&challenge_b64, 0x45 | 0x08); // UP | UV | AT | BE

    let resp = agent
        .post(format!("{base}/api/enroll/finish"))
        .send_json(json!({ "code": ENROLL_CODE, "credential": credential }))
        .unwrap();
    expect_error(resp, 403, "synced_credential");

    let c = client.clone();
    let status = blocking(move || c.status()).await.unwrap();
    assert!(status.devices.is_empty(), "{:?}", status.devices);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_regressing_counter_is_rejected() {
    let dir = scratch("counter-regression");
    let (client, _daemon) = start(&dir).await;
    let client = Arc::new(client);
    let base = client.base().to_owned();
    let agent = test_agent();

    let (key, user_handle_b64, _push_secret) = enroll(&dir, &base, &agent, "test-phone");

    let session = Session::new(dir.join("session"));
    let session_key = session.public_key().unwrap();

    // First window: approve with a forced counter of 5.
    let c = client.clone();
    let body = request_body(
        &session_key,
        "webauthn test: counter regression, first window",
    );
    let reply1 = blocking(move || c.request(&body)).await.unwrap();

    let resp = agent
        .post(format!("{base}/api/approve/start"))
        .send_json(json!({ "id": reply1.id }))
        .unwrap();
    let rcr: RequestChallengeResponse = expect_ok(resp);
    let challenge_b64 = b64url(rcr.public_key.challenge.as_slice());
    let assertion = key.assert_with_counter(&challenge_b64, 0x05, &user_handle_b64, 5);
    let resp = agent
        .post(format!("{base}/api/approve/finish"))
        .send_json(json!({ "id": reply1.id, "credential": assertion }))
        .unwrap();
    let body: serde_json::Value = expect_ok(resp);
    assert_eq!(body["approved"], reply1.id);

    // Second window on the same host and key (the first one stays open; two
    // windows per host is allowed).
    let c = client.clone();
    let body = request_body(
        &session_key,
        "webauthn test: counter regression, second window",
    );
    let reply2 = blocking(move || c.request(&body)).await.unwrap();

    let resp = agent
        .post(format!("{base}/api/approve/start"))
        .send_json(json!({ "id": reply2.id }))
        .unwrap();
    let rcr: RequestChallengeResponse = expect_ok(resp);
    let challenge_b64 = b64url(rcr.public_key.challenge.as_slice());
    let stale = key.assert_with_counter(&challenge_b64, 0x05, &user_handle_b64, 3);
    let resp = agent
        .post(format!("{base}/api/approve/finish"))
        .send_json(json!({ "id": reply2.id, "credential": stale }))
        .unwrap();
    expect_error(resp, 403, "assertion_rejected");

    // Start again (the failed finish used nothing up) and sign
    // with a counter that moves forward from the stored high-water mark.
    let resp = agent
        .post(format!("{base}/api/approve/start"))
        .send_json(json!({ "id": reply2.id }))
        .unwrap();
    let rcr: RequestChallengeResponse = expect_ok(resp);
    let challenge_b64 = b64url(rcr.public_key.challenge.as_slice());
    let fresh = key.assert_with_counter(&challenge_b64, 0x05, &user_handle_b64, 6);
    let resp = agent
        .post(format!("{base}/api/approve/finish"))
        .send_json(json!({ "id": reply2.id, "credential": fresh }))
        .unwrap();
    let body: serde_json::Value = expect_ok(resp);
    assert_eq!(body["approved"], reply2.id);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forgetting_a_device_removes_only_that_one_and_survives_reload() {
    if common::skips_on_worker("a console verb on the files") {
        return;
    }
    // Enrolment is the only way to get a real webauthn credential into
    // devices.json, so removal is tested against one rather than against a
    // hand-written fixture that could drift from what the daemon writes.
    let dir = scratch("forget-device");
    let (client, _daemon) = start(&dir).await;
    let base = client.base().to_owned();
    let agent = test_agent();

    let (_k1, _h1, _s1) = enroll(&dir, &base, &agent, "old-phone");
    let (_k2, _h2, _s2) = enroll(&dir, &base, &agent, "new-phone");

    let store = Store::new(&dir);
    assert_eq!(store.load_devices().unwrap().len(), 2, "both enrolled");

    assert_eq!(
        store.forget_device("ghost").unwrap(),
        None,
        "a handle nobody has is not a removal"
    );
    assert_eq!(
        store.load_devices().unwrap().len(),
        2,
        "a miss must not disturb the file"
    );

    let old_handle = store
        .load_devices()
        .unwrap()
        .into_iter()
        .find(|d| d.name == "old-phone")
        .unwrap()
        .handle();
    assert_eq!(store.forget_device(&old_handle).unwrap(), Some(1));

    // Re-read from disk, not from memory: the point of the verb is that the
    // next `serve` loads a list without the removed device in it.
    let left = common::store(&dir).load_devices().unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].name, "new-phone");
    assert!(
        left[0].push_secret_sha256.is_some(),
        "the surviving device keeps its push secret"
    );

    let last = store.load_devices().unwrap()[0].handle();
    assert_eq!(
        store.forget_device(&last).unwrap(),
        Some(0),
        "removing the last approver is allowed; only the console can undo it"
    );
    assert!(common::store(&dir).load_devices().unwrap().is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_devices_may_share_a_name_and_are_still_separable() {
    if common::skips_on_worker("a console verb on the files") {
        return;
    }
    // The case that bit: a replacement enrolled under the name it replaces.
    // Both answer to "7phone"; only the handle tells them apart, and a
    // name-matching removal would take the working one with the stale one.
    let dir = scratch("same-name");
    let (client, _daemon) = start(&dir).await;
    let base = client.base().to_owned();
    let agent = test_agent();

    // Two devices can still share a name in a store written before the
    // daemon refused it, which is the state an upgrade inherits, so the
    // separation has to work regardless of how they got there.
    let _ = enroll(&dir, &base, &agent, "7phone");
    let _ = enroll(&dir, &base, &agent, "7phone-2");
    let store = Store::new(&dir);
    let mut devices = store.load_devices().unwrap();
    devices[1].name = "7phone".to_owned();
    store.save_devices(&devices).unwrap();

    let devices = store.load_devices().unwrap();
    assert_eq!(devices.len(), 2, "one name, two devices");
    let handles: Vec<String> = devices.iter().map(|d| d.handle()).collect();
    assert_ne!(handles[0], handles[1], "handles distinguish them");

    assert_eq!(
        store.match_devices("7phone").unwrap().len(),
        2,
        "the name is ambiguous and must be seen to be"
    );
    assert_eq!(
        store.match_devices(&handles[0]).unwrap().len(),
        1,
        "a handle is not"
    );

    assert_eq!(store.forget_device(&handles[0]).unwrap(), Some(1));
    let left = common::store(&dir).load_devices().unwrap();
    assert_eq!(left.len(), 1, "the other one survives");
    assert_eq!(left[0].handle(), handles[1]);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_name_already_enrolled_is_refused() {
    // An app reinstall is a fresh enrollment, and it used to add a second
    // device under the same name rather than being refused -- leaving two
    // approvers that nothing on screen could tell apart.
    let dir = scratch("name-taken");
    let (client, _daemon) = start(&dir).await;
    let base = client.base().to_owned();
    let agent = test_agent();

    let _ = enroll(&dir, &base, &agent, "phone");
    assert_eq!(common::store(&dir).load_devices().unwrap().len(), 1);

    let (key, ccr) = enroll_start(&dir, &base, &agent, "phone");
    let challenge_b64 = b64url(ccr.public_key.challenge.as_slice());
    let credential = key.register(&challenge_b64, 0x45); // UP | UV | AT
    let resp = agent
        .post(format!("{base}/api/enroll/finish"))
        .send_json(json!({ "code": ENROLL_CODE, "credential": credential }))
        .unwrap();
    expect_error(resp, 409, "name_taken");

    assert_eq!(
        common::store(&dir).load_devices().unwrap().len(),
        1,
        "the refused enrollment added nothing"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enrollment_returns_a_secret_only_once_and_stores_its_hash() {
    let dir = scratch("secret-once");
    let (client, _daemon) = start(&dir).await;
    let base = client.base().to_owned();
    let agent = test_agent();

    let (_key, _user_handle_b64, push_secret) = enroll(&dir, &base, &agent, "test-phone");

    let contents = common::devices_text(&dir);
    let expected_hash = sha256_hex(&push_secret);
    assert!(
        contents.contains(&expected_hash),
        "devices.json is missing push_secret_sha256:\n{contents}"
    );
    assert!(
        !contents.contains(&push_secret),
        "devices.json must not contain the raw push secret:\n{contents}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------
// Terraform jobs: the same ceremony, over a job's scope.
// ---------------------------------------------------------------------

mod common;

fn hex64(c: char) -> String {
    c.to_string().repeat(64)
}

/// Trust `project` at the revision and schema [`apply_scope`] names, so
/// the daemon accepts an apply planned from it.
fn trust_for_apply(dir: &std::path::Path, project: &str) {
    let record = shoephone::store::TrustRecord {
        project: project.into(),
        digest: hex64('1'),
        schema: hex64('2'),
        job: common::SEEDED_JOB,
        at: 1,
    };
    common::store(dir).save_trusted(&[record]).unwrap();
    common::ledger_trust(dir, project, common::SEEDED_JOB);
}

/// A well-formed apply scope for `project` and the display that backs it.
fn apply_scope(project: &str) -> (serde_json::Value, serde_json::Value) {
    let manifest = r#"{"region":"us-east-1"}"#;
    let address_text = "create aws_s3_bucket.logs\n";
    let scope = json!({
        "kind": "apply",
        "project": project,
        "revision": hex64('1'),
        "schema": hex64('2'),
        "manifest": sha256_hex(manifest),
        "baseline_manifest": null,
        "baseline_status": "none",
        "plan": hex64('3'),
        "destructive": false,
        "counts": { "create": 1, "update": 0, "replace": 0, "delete": 0 },
        "addresses": sha256_hex(address_text),
    });
    let display = json!({
        "manifest": manifest,
        "baseline_manifest": null,
        "address_text": address_text,
    });
    (scope, display)
}

/// File an apply for `net`, have its runner plan and submit, and return the
/// job id once it is waiting on the approver.
async fn waiting_apply(
    client: &Arc<Client>,
    runner: &ssh_key::PrivateKey,
) -> (u64, serde_json::Value) {
    let c = client.clone();
    let id = blocking(move || {
        c.apply(&shoephone::api::ApplyBody {
            project: "net".into(),
            manifest: "{}".into(),
            allow_destroy: false,
            reason: "webauthn test: apply".into(),
            requester: "agent".into(),
            context: None,
        })
    })
    .await
    .unwrap()
    .id;
    let (base, key) = (client.base().to_owned(), runner.clone());
    let (scope, display) = apply_scope("net");
    blocking(move || {
        let polled = common::runner_post(&base, &key, "r1", "/api/runner/poll", &json!({}), None);
        assert_eq!(polled.http, 200);
        let body = json!({ "id": id, "scope": scope, "display": display });
        let submitted =
            common::runner_post(&base, &key, "r1", "/api/runner/submit", &body, Some(id));
        assert_eq!(
            submitted.http,
            200,
            "{}",
            String::from_utf8_lossy(&submitted.body)
        );
    })
    .await;
    (id, apply_scope("net").0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apply_approval_with_real_assertion_moves_job_to_approved() {
    let dir = scratch("job-approve");
    let runner = common::runner_key();
    let (client, _daemon) = common::start_runners(&dir, &[("net", "r1")], &[("r1", &runner)]).await;
    trust_for_apply(&dir, "net");
    let client = Arc::new(client);
    let base = client.base().to_owned();
    let agent = test_agent();
    let (mut key, user_handle_b64, _secret) = enroll(&dir, &base, &agent, "test-phone");

    let (id, _) = waiting_apply(&client, &runner).await;

    let resp = agent.get(format!("{base}/api/pending")).call().unwrap();
    let state: ApproverState = expect_ok(resp);
    assert!(state.pending.is_none());
    let view = state.job.expect("the waiting apply is in the pending view");
    assert_eq!(view.id, id);
    assert_eq!(view.project, "net");
    assert_eq!(view.kind, "apply");
    assert_eq!(view.requester, "agent");
    assert_eq!(view.nonce.len(), 64);
    assert_eq!(
        view.display.address_text.as_deref(),
        Some("create aws_s3_bucket.logs\n")
    );

    let resp = agent
        .post(format!("{base}/api/approve/start"))
        .send_json(json!({ "id": id }))
        .unwrap();
    let rcr: RequestChallengeResponse = expect_ok(resp);
    let expected_bytes = format!(
        "shoephone-apply-v1\nproject=net\nrevision={}\nschema={}\nmanifest={}\n\
         baseline_manifest=none\nbaseline_status=none\nplan={}\ndestructive=0\n\
         create=1\nupdate=0\nreplace=0\ndelete=0\naddresses={}\nnonce={}\n",
        hex64('1'),
        hex64('2'),
        sha256_hex(r#"{"region":"us-east-1"}"#),
        hex64('3'),
        sha256_hex("create aws_s3_bucket.logs\n"),
        view.nonce
    );
    assert_eq!(
        b64url(rcr.public_key.challenge.as_slice()),
        b64url(&sha256(expected_bytes.as_bytes()))
    );

    let challenge_b64 = b64url(rcr.public_key.challenge.as_slice());
    let assertion = key.assert(&challenge_b64, 0x05, &user_handle_b64);
    let resp = agent
        .post(format!("{base}/api/approve/finish"))
        .send_json(json!({ "id": id, "credential": assertion }))
        .unwrap();
    let body: serde_json::Value = expect_ok(resp);
    assert_eq!(body["approved"], id);

    let c = client.clone();
    let status = blocking(move || c.job(id)).await.unwrap();
    assert_eq!(status.state, "approved");

    let _ = std::fs::remove_dir_all(&dir);
}

/// The page's own verification, run under node against the JSON a real
/// daemon serves for a waiting apply and the challenge it issues for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_page_accepts_the_daemons_pending_job_and_refuses_a_tampered_one() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let dir = scratch("job-page");
    let runner = common::runner_key();
    let (client, _daemon) = common::start_runners(&dir, &[("net", "r1")], &[("r1", &runner)]).await;
    trust_for_apply(&dir, "net");
    let client = Arc::new(client);
    let base = client.base().to_owned();
    let agent = test_agent();
    let (_key, _handle, _secret) = enroll(&dir, &base, &agent, "test-phone");
    let (id, _) = waiting_apply(&client, &runner).await;

    let pending = agent
        .get(format!("{base}/api/pending"))
        .call()
        .unwrap()
        .body_mut()
        .read_to_string()
        .unwrap();
    let resp = agent
        .post(format!("{base}/api/approve/start"))
        .send_json(json!({ "id": id }))
        .unwrap();
    let rcr: RequestChallengeResponse = expect_ok(resp);
    let challenge = b64url(rcr.public_key.challenge.as_slice());

    let page = shoephone::server::PAGE;
    let start = page.find("<script>").unwrap() + "<script>".len();
    let script = &page[start..page.find("</script>").unwrap()];
    let program = format!(
        "{prelude}\n{script}\nconst STATE = {pending};\nconst CHALLENGE = {challenge:?};\n{harness}\n",
        prelude = include_str!("fixtures/node-prelude.js"),
        harness = r#"
const assert = require('node:assert/strict');
(async () => {
  const j = STATE.job;
  assert.equal(j.id, %ID%);
  const job = () => structuredClone({kind: j.kind, project: j.project, scope: j.scope, display: j.display, nonce: j.nonce, challenge: CHALLENGE});
  assert.ok(await verifyJob(job()));
  for (const tamper of [
    x => { x.display.manifest += ' '; },
    x => { x.display.address_text = 'create other.thing\n'; },
    x => { delete x.display.address_text; },
    x => { x.scope.counts.create = 2; },
    x => { x.scope.destructive = true; },
    x => { x.nonce = 'x'; },
  ]) {
    const x = job(); tamper(x);
    await assert.rejects(verifyJob(x), {message: "the daemon's challenge does not match the request on screen"});
  }
  console.log('real daemon json ok');
})().catch(e => { console.error(e); process.exit(1); });
"#.replace("%ID%", &id.to_string()),
    );
    let mut child = match Command::new("node")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            eprintln!(
                "skipping: node is not runnable ({e}); the page was not run against the daemon's JSON"
            );
            return;
        }
    };
    child
        .stdin
        .take()
        .unwrap()
        .write_all(program.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "the page rejected the daemon's own job:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn assertion_over_ssh_challenge_cannot_approve_job() {
    let dir = scratch("job-ssh-assertion");
    let runner = common::runner_key();
    let (client, _daemon) = common::start_runners(&dir, &[("net", "r1")], &[("r1", &runner)]).await;
    trust_for_apply(&dir, "net");
    let client = Arc::new(client);
    let base = client.base().to_owned();
    let agent = test_agent();
    let (mut key, user_handle_b64, _secret) = enroll(&dir, &base, &agent, "test-phone");

    // An SSH request goes through the ceremony and is approved, which also
    // frees the approver's one slot.
    let session = Session::new(dir.join("session"));
    let session_key = session.public_key().unwrap();
    let c = client.clone();
    let body = request_body(&session_key, "webauthn test: ssh first");
    let reply = blocking(move || c.request(&body)).await.unwrap();
    let resp = agent
        .post(format!("{base}/api/approve/start"))
        .send_json(json!({ "id": reply.id }))
        .unwrap();
    let rcr: RequestChallengeResponse = expect_ok(resp);
    let ssh_challenge = b64url(rcr.public_key.challenge.as_slice());
    let assertion = key.assert(&ssh_challenge, 0x05, &user_handle_b64);
    let resp = agent
        .post(format!("{base}/api/approve/finish"))
        .send_json(json!({ "id": reply.id, "credential": assertion }))
        .unwrap();
    let _: serde_json::Value = expect_ok(resp);

    // A fresh assertion, with a fresh counter, over that same SSH challenge.
    let stale = key.assert(&ssh_challenge, 0x05, &user_handle_b64);

    let (id, _) = waiting_apply(&client, &runner).await;
    let resp = agent
        .post(format!("{base}/api/approve/start"))
        .send_json(json!({ "id": id }))
        .unwrap();
    let rcr: RequestChallengeResponse = expect_ok(resp);
    assert_ne!(b64url(rcr.public_key.challenge.as_slice()), ssh_challenge);

    let resp = agent
        .post(format!("{base}/api/approve/finish"))
        .send_json(json!({ "id": id, "credential": stale }))
        .unwrap();
    expect_error(resp, 403, "assertion_rejected");

    let c = client.clone();
    let status = blocking(move || c.job(id)).await.unwrap();
    assert_eq!(status.state, "waiting", "the job must still be waiting");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attest_request_nobody_answered_does_not_block_an_ssh_request() {
    // From the closing review: only the attest endpoints and the approve
    // page used to notice that it had timed out, so with its requester gone
    // every other kind of request was refused `busy` without end.
    let dir = scratch("attest-lapsed");
    let policy = PolicyConfig {
        pending_ttl_minutes: Some(0),
        base_cooldown_minutes: Some(0),
        ..PolicyConfig::default()
    };
    let (client, _daemon) = start_with(&dir, policy).await;
    let base = client.base().to_owned();
    let agent = test_agent();
    let _ = enroll(&dir, &base, &agent, "test-phone");
    let body = AttestBody {
        service: "board".into(),
        fields: vec![AttestField {
            key: "action".into(),
            value: "admin_user_add".into(),
        }],
        service_nonce: "c2VydmljZS1ub25jZS0xMjM0NTY3OA".into(),
        requester: "agent".into(),
        reason: "add a helper account".into(),
        context: None,
    };
    let client = Arc::new(client);
    let c = client.clone();
    blocking(move || c.attest(&body)).await.unwrap();
    let session_key = Session::new(dir.join("session")).public_key().unwrap();
    let body = request_body(&session_key, "webauthn test: after a lapsed attest");
    blocking(move || client.request(&body)).await.unwrap();

    let _ = std::fs::remove_dir_all(&dir);
}

/// The attest flow end to end, checked the way an outside service checks
/// it: rebuild the statement from its own copy, then verify the assertion
/// against the public key `status` lists, never trusting the daemon's word.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attest_returns_an_assertion_a_service_can_verify_itself() {
    let dir = scratch("attest");
    let (client, _daemon) = start(&dir).await;
    let client = Arc::new(client);
    let base = client.base().to_owned();
    let agent = test_agent();
    let (mut key, user_handle_b64, _) = enroll(&dir, &base, &agent, "test-phone");

    // What the service pinned: the approver key from `status`.
    let status: StatusReply = expect_ok(agent.get(format!("{base}/api/status")).call().unwrap());
    assert_eq!(status.approvers.len(), 1);
    let pinned = status.approvers[0].clone();
    assert_eq!(pinned.credential_id, b64url(&key.cred_id));
    assert_eq!(pinned.alg, -7);

    let fields = vec![
        AttestField {
            key: "action".into(),
            value: "admin_user_add".into(),
        },
        AttestField {
            key: "user".into(),
            value: "helper".into(),
        },
    ];
    let service_nonce = "c2VydmljZS1ub25jZS0xMjM0NTY3OA".to_owned();
    let body = AttestBody {
        service: "board".into(),
        fields: fields.clone(),
        service_nonce: service_nonce.clone(),
        requester: "agent".into(),
        reason: "add a helper account".into(),
        context: None,
    };

    // An unknown service is refused before anyone is asked.
    let mut other = body.clone();
    other.service = "bank".into();
    let resp = agent
        .post(format!("{base}/api/attest"))
        .send_json(&other)
        .unwrap();
    expect_error(resp, 400, "unknown_service");

    let c = client.clone();
    let b = body.clone();
    let reply = blocking(move || c.attest(&b)).await.unwrap();

    // While it waits, nothing else may be asked.
    let resp = agent
        .post(format!("{base}/api/attest"))
        .send_json(&body)
        .unwrap();
    expect_error(resp, 409, "busy");

    let state: ApproverState = expect_ok(agent.get(format!("{base}/api/pending")).call().unwrap());
    assert!(state.pending.is_none() && state.job.is_none());
    let view = state.attest.expect("the attest request is waiting");
    assert_eq!(view.id, reply.id);
    assert_eq!(view.description, "Board admin action");
    assert_eq!(view.fields, fields);
    assert_eq!(view.match_code, reply.match_code);

    let c = client.clone();
    let id = reply.id;
    assert_eq!(
        blocking(move || c.attest_poll(id)).await.unwrap(),
        AttestStatus::Pending
    );

    let rcr: RequestChallengeResponse = expect_ok(
        agent
            .post(format!("{base}/api/approve/start"))
            .send_json(json!({ "id": reply.id }))
            .unwrap(),
    );
    let statement = format!(
        "shoephone-attest-v1\nservice=board\naction=admin_user_add\nuser=helper\nservice_nonce={service_nonce}\nnonce={}\n",
        view.nonce
    );
    let challenge_b64 = b64url(rcr.public_key.challenge.as_slice());
    assert_eq!(challenge_b64, b64url(&sha256(statement.as_bytes())));

    let assertion = key.assert(&challenge_b64, 0x05, &user_handle_b64);
    let done: serde_json::Value = expect_ok(
        agent
            .post(format!("{base}/api/approve/finish"))
            .send_json(json!({ "id": reply.id, "credential": assertion }))
            .unwrap(),
    );
    assert_eq!(done["approved"], reply.id);

    let c = client.clone();
    let (nonce, got) = match blocking(move || c.attest_poll(id)).await.unwrap() {
        AttestStatus::Approved {
            nonce,
            assertion,
            device,
        } => {
            assert_eq!(device, "test-phone");
            (nonce, assertion)
        }
        other => panic!("expected approved, got {other:?}"),
    };
    assert_eq!(nonce, view.nonce);

    // The service's own check.
    let bytes = |field: &str| {
        URL_SAFE_NO_PAD
            .decode(got["response"][field].as_str().unwrap())
            .unwrap()
    };
    let client_data = bytes("clientDataJSON");
    let auth_data = bytes("authenticatorData");
    let signature = bytes("signature");
    let cd: serde_json::Value = serde_json::from_slice(&client_data).unwrap();
    let rebuilt = format!(
        "shoephone-attest-v1\nservice=board\naction=admin_user_add\nuser=helper\nservice_nonce={service_nonce}\nnonce={nonce}\n"
    );
    assert_eq!(cd["challenge"], b64url(&sha256(rebuilt.as_bytes())));
    assert_eq!(cd["type"], "webauthn.get");
    assert_eq!(cd["origin"], "http://localhost");
    assert_eq!(&auth_data[..32], &sha256(b"localhost"));
    assert_eq!(auth_data[32] & 0x05, 0x05, "user present and verified");
    let mut point = vec![0x04];
    for c in ["x", "y"] {
        point.extend(
            URL_SAFE_NO_PAD
                .decode(pinned.jwk[c].as_str().unwrap())
                .unwrap(),
        );
    }
    let mut signed = auth_data.clone();
    signed.extend_from_slice(&sha256(&client_data));
    ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_ASN1, &point)
        .verify(&signed, &signature)
        .expect("the assertion verifies against the pinned key");

    // The slot is free again, and the request can't be approved twice.
    let resp = agent
        .post(format!("{base}/api/approve/start"))
        .send_json(json!({ "id": reply.id }))
        .unwrap();
    expect_error(resp, 404, "no_such_request");
    let c = client.clone();
    let b = body.clone();
    let second = blocking(move || c.attest(&b)).await.unwrap();
    let resp = agent
        .post(format!("{base}/api/decline"))
        .send_json(json!({ "id": second.id }))
        .unwrap();
    let _: serde_json::Value = expect_ok(resp);
    let c = client.clone();
    let id = second.id;
    assert_eq!(
        blocking(move || c.attest_poll(id)).await.unwrap(),
        AttestStatus::Declined
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------
// A forgotten device's approvals do not survive a restart.
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
enum Approved {
    Recipe,
    Apply,
    Attest,
}

/// Which devices are enrolled, and which one `forget` removes before the
/// daemon starts again. The first one always approves.
#[derive(Debug, Clone, Copy)]
enum Forgotten {
    OnlyOne,
    ApproverOfTwo,
    OtherOne,
}

/// A daemon that serves the recipe `sweep`, the project `net` and the
/// attest service `board`.
fn forget_config(dir: &Path, runner: &ssh_key::PrivateKey) -> Config {
    let mut config = common::test_config(
        dir,
        &dir.join("user_ca"),
        None,
        &[("net", "r1")],
        &[("r1", runner)],
    );
    config.recipes.insert(
        "sweep".into(),
        RecipeConfig {
            runner: "r1".into(),
            parallel: false,
        },
    );
    config.attest.insert(
        "board".into(),
        AttestServiceConfig {
            description: "Board admin action".into(),
        },
    );
    config
}

/// File a recipe run and submit its scope as the runner does.
async fn waiting_recipe(base: &str, runner: &ssh_key::PrivateKey) -> u64 {
    let (base, key) = (base.to_owned(), runner.clone());
    blocking(move || {
        let post = |path: &str, body: serde_json::Value, job| {
            let reply = common::runner_post(&base, &key, "r1", path, &body, job);
            assert_eq!(reply.http, 200, "{}", String::from_utf8_lossy(&reply.body));
            reply.body
        };
        let entry = json!({
            "name": "sweep", "description": "Sweep the floor",
            "definition": hex64('d'), "timeout_minutes": 2, "params": [],
        });
        post("/api/runner/recipes", json!({ "recipes": [entry] }), None);
        let filed: serde_json::Value = test_agent()
            .post(format!("{base}/api/run"))
            .send_json(json!({ "recipe": "sweep", "reason": "forget test" }))
            .map(expect_ok)
            .unwrap();
        let id = filed["id"].as_u64().unwrap();
        post("/api/runner/poll", json!({}), None);
        let args: Vec<String> = Vec::new();
        let scope = json!({
            "kind": "recipe", "recipe": "sweep", "definition": hex64('d'),
            "args": shoephone::scope::args_digest(&args), "tree": null,
            "runner_nonce": hex64('e'),
        });
        let display = json!({
            "recipe": { "description": "Sweep the floor", "args": args, "secrets": [] },
        });
        let body = json!({ "id": id, "scope": scope, "display": display });
        post("/api/runner/submit", body, Some(id));
        id
    })
    .await
}

/// Approve a request of `kind`, stop, forget a device, start again.
/// Returns whether the approval can still be collected.
async fn collectable_after_forget(kind: Approved, forgotten: Forgotten) -> bool {
    let dir = scratch(&format!("forget-{kind:?}-{forgotten:?}"));
    let runner = common::runner_key();
    UserCa::generate("test CA")
        .unwrap()
        .write_openssh_file(&dir.join("user_ca"))
        .unwrap();
    let (client, _daemon) = common::start_config(forget_config(&dir, &runner)).await;
    trust_for_apply(&dir, "net");
    let client = Arc::new(client);
    let base = client.base().to_owned();
    let agent = test_agent();
    let (mut key, user, _) = enroll(&dir, &base, &agent, "approver");
    if !matches!(forgotten, Forgotten::OnlyOne) {
        enroll(&dir, &base, &agent, "other");
    }

    let id = match kind {
        Approved::Recipe => waiting_recipe(&base, &runner).await,
        Approved::Apply => waiting_apply(&client, &runner).await.0,
        Approved::Attest => {
            let filed: serde_json::Value = expect_ok(
                agent
                    .post(format!("{base}/api/attest"))
                    .send_json(json!({
                        "service": "board",
                        "fields": [{ "key": "action", "value": "delete" }],
                        "service_nonce": "0123456789abcdef",
                        "reason": "forget test",
                    }))
                    .unwrap(),
            );
            filed["id"].as_u64().unwrap()
        }
    };
    let rcr: RequestChallengeResponse = expect_ok(
        agent
            .post(format!("{base}/api/approve/start"))
            .send_json(json!({ "id": id }))
            .unwrap(),
    );
    let challenge = b64url(rcr.public_key.challenge.as_slice());
    let assertion = key.assert(&challenge, 0x05, &user);
    let _: serde_json::Value = expect_ok(
        agent
            .post(format!("{base}/api/approve/finish"))
            .send_json(json!({ "id": id, "credential": assertion }))
            .unwrap(),
    );

    let gone = match forgotten {
        Forgotten::OtherOne => "other",
        _ => "approver",
    };
    common::forget_device_named(&dir, gone);

    let path = match kind {
        Approved::Attest => format!("/api/attest/{id}"),
        _ => format!("/api/job/{id}"),
    };
    let mut found = Vec::new();
    // Twice: what the first start drops, the second cannot bring back.
    for _ in 0..2 {
        let (client, _daemon) = common::start_config(forget_config(&dir, &runner)).await;
        let mut reply = agent
            .get(format!("{}{path}", client.base()))
            .call()
            .unwrap();
        // A job that is gone is a 404; an attest request answers `gone`.
        let held = match kind {
            Approved::Attest => {
                let body: serde_json::Value = expect_ok(reply);
                body["state"] == "approved"
            }
            _ => {
                let status = reply.status().as_u16();
                assert!(status == 200 || status == 404, "{status}");
                let _ = reply.body_mut().read_to_vec();
                status == 200
            }
        };
        found.push(held);
        // Dropped from the file too, and not only from what was answered.
        // An attest request is under `attests`, a job under `jobs`.
        if found == [false] {
            let state = common::saved_state(&dir).unwrap();
            let state: serde_json::Value = serde_json::from_str(&state).unwrap();
            let (list, held) = match kind {
                Approved::Attest => ("attests", &state["attests"]["attests"]),
                _ => ("jobs", &state["jobs"]["jobs"]),
            };
            assert_eq!(held, &serde_json::json!([]), "{list}");
        }
    }
    let kept = found == [true, true];
    assert!(kept || found == [false, false], "{found:?}");
    if !matches!(kind, Approved::Attest) {
        let (client, _daemon) = common::start_config(forget_config(&dir, &runner)).await;
        let (base, key) = (client.base().to_owned(), runner.clone());
        let claim = blocking(move || {
            common::runner_post(
                &base,
                &key,
                "r1",
                "/api/runner/claim",
                &json!({ "id": id }),
                Some(id),
            )
        })
        .await;
        assert_eq!(claim.http, if kept { 200 } else { 404 }, "{kind:?}");
    }
    kept
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forgotten_devices_approval_does_not_come_back() {
    for kind in [Approved::Recipe, Approved::Apply, Approved::Attest] {
        for forgotten in [Forgotten::OnlyOne, Forgotten::ApproverOfTwo] {
            assert!(
                !collectable_after_forget(kind, forgotten).await,
                "{kind:?} {forgotten:?}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forgetting_another_device_keeps_an_approval() {
    for kind in [Approved::Recipe, Approved::Apply, Approved::Attest] {
        assert!(
            collectable_after_forget(kind, Forgotten::OtherOne).await,
            "{kind:?}"
        );
    }
}

/// Rows the Worker writes for one SSH approval, from the request to the
/// certificate, for an hour of a runner polling every 5 s, and for an
/// administrator's enrollment and removal, counted in the local runtime.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a measurement, on the Worker"]
async fn the_rows_an_approval_and_an_hour_of_polls_write() {
    let dir = scratch("rows");
    let ca_key = dir.join("user_ca");
    UserCa::generate("test CA")
        .unwrap()
        .write_openssh_file(&ca_key)
        .unwrap();
    let runner = common::runner_key();
    let config = common::test_config(&dir, &ca_key, None, &[("net", "r1")], &[("r1", &runner)]);
    let (client, _daemon) = common::start_remembering(config).await;
    let base = client.base().to_owned();
    let session = Session::new(dir.join("session"));
    let session_key = session.public_key().unwrap();
    blocking(move || {
        let agent = test_agent();
        let rows = || {
            let (_, body) = common::hook(&dir, "GET", "meter", None);
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            body["rows_written"].as_u64().unwrap()
        };
        let before = rows();
        let (mut key, user_handle, _) = enroll(&dir, &base, &agent, "test-phone");
        eprintln!("ROWS enrollment: {}", rows() - before);

        let before = rows();
        let reply = client
            .request(&request_body(&session_key, "measure"))
            .unwrap();
        let resp = agent
            .post(format!("{base}/api/approve/start"))
            .send_json(json!({ "id": reply.id }))
            .unwrap();
        let rcr: RequestChallengeResponse = expect_ok(resp);
        let challenge = b64url(rcr.public_key.challenge.as_slice());
        let resp = agent
            .post(format!("{base}/api/approve/finish"))
            .send_json(json!({
                "id": reply.id,
                "credential": key.assert(&challenge, 0x05, &user_handle),
            }))
            .unwrap();
        let _: serde_json::Value = expect_ok(resp);
        client.issue("web01", &session_key).unwrap();
        eprintln!("ROWS one SSH approval: {}", rows() - before);

        let before = rows();
        for n in 1..=720 {
            assert_eq!(common::hook(&dir, "POST", "advance", Some(b"5")).0, 200);
            let path = "/api/runner/poll";
            let reply =
                common::runner_call_ahead(n * 5, &base, &runner, "r1", "POST", path, b"{}", None);
            assert_eq!(reply.http, 200);
        }
        eprintln!("ROWS an hour of polls (720): {}", rows() - before);

        let token = std::env::var("SHOEPHONE_TEST_ADMIN_TOKEN").unwrap();
        for (verb, body, what) in [
            ("enroll", json!({ "name": "second" }), "an admin enroll"),
            (
                "forget",
                json!({ "target": "test-phone" }),
                "an admin forget",
            ),
        ] {
            let before = rows();
            let resp = agent
                .post(format!("{base}/api/admin/{verb}"))
                .header("authorization", format!("Bearer {token}"))
                .send_json(body)
                .unwrap();
            let _: serde_json::Value = expect_ok(resp);
            eprintln!("ROWS {what}: {}", rows() - before);
        }
    })
    .await;
}

/// A code opens the ceremony it was started with and no other (final security
/// review, S6): finishing under a code issued since would enroll the earlier
/// name and use up the later code.
#[tokio::test]
async fn an_enrollment_finishes_only_under_the_code_it_started_with() {
    let dir = scratch("enroll-code");
    let (client, _daemon) = start(&dir).await;
    let base = client.base().to_owned();
    tokio::task::spawn_blocking(move || {
        let agent = test_agent();
        let (key, ccr) = enroll_start(&dir, &base, &agent, "first");
        let challenge = b64url(ccr.public_key.challenge.as_slice());
        let credential = key.register(&challenge, 0x45);
        let open = |code: &str, name: &str| {
            common::store(&dir)
                .save_enroll_code(&EnrollCode {
                    sha256: sha256_hex(code),
                    device_name: name.to_owned(),
                    expires_at: now_unix() + 600,
                    failures: 0,
                })
                .unwrap()
        };
        let finish = |code: &str| {
            agent
                .post(format!("{base}/api/enroll/finish"))
                .send_json(json!({ "code": code, "credential": &credential }))
                .unwrap()
        };
        open("LATERONE", "second");
        expect_error(finish("LATERONE"), 409, "no_ceremony");
        let store = common::store(&dir);
        assert_eq!(
            store.load_enroll_code().unwrap().unwrap().device_name,
            "second"
        );
        assert!(store.load_devices().unwrap().is_empty());
        // The ceremony was not taken: its own code still finishes it. A
        // daemon that restarts in between drops it, by its own rule, since
        // another code was open.
        if std::env::var_os("SHOEPHONE_TEST_RESTART").is_none() {
            open(ENROLL_CODE, "first");
            let _: serde_json::Value = expect_ok(finish(ENROLL_CODE));
            let devices = common::store(&dir).load_devices().unwrap();
            assert_eq!(devices[0].name, "first");
        }
    })
    .await
    .unwrap();
}

// ---------------------------------------------------------------------
// What a browser is asked for. No test here runs a real browser.
// ---------------------------------------------------------------------

/// Chromium refuses to make a credential when `userVerification` is
/// `preferred` and the options also require a protection policy, so none is
/// sent. The rest of the options stand, and enrollment finishes.
#[tokio::test]
async fn enroll_start_asks_for_no_credential_protection_policy() {
    let dir = scratch("enroll-options");
    let (client, _daemon) = start(&dir).await;
    let base = client.base().to_owned();
    tokio::task::spawn_blocking(move || {
        let agent = test_agent();
        common::store(&dir)
            .save_enroll_code(&EnrollCode {
                sha256: sha256_hex(ENROLL_CODE),
                device_name: "yubikey".to_owned(),
                expires_at: now_unix() + 600,
                failures: 0,
            })
            .unwrap();
        let options: serde_json::Value = expect_ok(
            agent
                .post(format!("{base}/api/enroll/start"))
                .send_json(json!({ "code": ENROLL_CODE }))
                .unwrap(),
        );
        let text = options.to_string();
        for member in [
            "credentialProtectionPolicy",
            "enforceCredentialProtectionPolicy",
        ] {
            assert!(!text.contains(member), "{member}: {text}");
        }
        let asked = &options["publicKey"];
        assert_eq!(
            asked["authenticatorSelection"]["userVerification"],
            "preferred"
        );
        assert_eq!(
            asked["pubKeyCredParams"],
            json!([
                {"type": "public-key", "alg": -7},
                {"type": "public-key", "alg": -257},
            ])
        );

        let ccr: CreationChallengeResponse = serde_json::from_value(options).unwrap();
        let key = SoftKey::new("localhost", "http://localhost");
        let challenge = b64url(ccr.public_key.challenge.as_slice());
        let _: serde_json::Value = expect_ok(
            agent
                .post(format!("{base}/api/enroll/finish"))
                .send_json(
                    json!({ "code": ENROLL_CODE, "credential": key.register(&challenge, 0x45) }),
                )
                .unwrap(),
        );
    })
    .await
    .unwrap();
}

/// What the protection policy was asked for is held by the daemon's side
/// without it: a key that verified its holder when it enrolled must do so to
/// approve. One that did not, such as a key with no PIN, approves without.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_that_enrolled_with_verification_cannot_approve_without_it() {
    for (name, enrolled_flags, refused) in [("uv-kept", 0x45, true), ("uv-never", 0x41, false)] {
        let dir = scratch(name);
        let (client, _daemon) = start(&dir).await;
        let client = Arc::new(client);
        let base = client.base().to_owned();
        let agent = test_agent();

        let (mut key, ccr) = enroll_start(&dir, &base, &agent, "yubikey");
        let challenge = b64url(ccr.public_key.challenge.as_slice());
        let user_handle = b64url(ccr.public_key.user.id.as_slice());
        let credential = key.register(&challenge, enrolled_flags);
        let _: serde_json::Value = expect_ok(
            agent
                .post(format!("{base}/api/enroll/finish"))
                .send_json(json!({ "code": ENROLL_CODE, "credential": credential }))
                .unwrap(),
        );

        let session_key = Session::new(dir.join("session")).public_key().unwrap();
        let c = client.clone();
        let body = request_body(&session_key, "webauthn test: user verification");
        let reply = blocking(move || c.request(&body)).await.unwrap();
        let rcr: RequestChallengeResponse = expect_ok(
            agent
                .post(format!("{base}/api/approve/start"))
                .send_json(json!({ "id": reply.id }))
                .unwrap(),
        );
        let challenge = b64url(rcr.public_key.challenge.as_slice());
        // Touched, and nobody verified.
        let assertion = key.assert(&challenge, 0x01, &user_handle);
        let resp = agent
            .post(format!("{base}/api/approve/finish"))
            .send_json(json!({ "id": reply.id, "credential": assertion }))
            .unwrap();
        if refused {
            expect_error(resp, 403, "assertion_rejected");
        } else {
            let _: serde_json::Value = expect_ok(resp);
        }
    }
}
