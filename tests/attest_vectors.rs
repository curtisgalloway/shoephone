// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The shared attest statement vectors, checked against this daemon's own
//! derivation. The approver app and the services that verify attestations
//! carry copies of `tests/fixtures/attest-vectors.json`.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use shoephone::attest::AttestScope;

#[derive(serde::Deserialize)]
struct Doc {
    vectors: Vec<Vector>,
}

#[derive(serde::Deserialize)]
struct Field {
    key: String,
    value: String,
}

#[derive(serde::Deserialize)]
struct Vector {
    name: String,
    service: String,
    fields: Vec<Field>,
    service_nonce: String,
    nonce: String,
    bytes_to_sign: String,
    challenge_sha256_hex: String,
    challenge_base64url: String,
}

#[test]
fn every_vector_matches() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/attest-vectors.json"
    );
    let doc: Doc = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert!(!doc.vectors.is_empty());
    for v in doc.vectors {
        let scope = AttestScope {
            service: v.service,
            fields: v.fields.into_iter().map(|f| (f.key, f.value)).collect(),
            service_nonce: v.service_nonce,
        };
        let bytes = scope.bytes_to_sign(&v.nonce).expect(&v.name);
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            v.bytes_to_sign,
            "{}",
            v.name
        );
        let challenge = scope.challenge(&v.nonce).unwrap();
        let hex: String = challenge.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, v.challenge_sha256_hex, "{}", v.name);
        assert_eq!(
            URL_SAFE_NO_PAD.encode(challenge),
            v.challenge_base64url,
            "{}",
            v.name
        );
    }
}
