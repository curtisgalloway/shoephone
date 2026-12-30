// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! Runner identity: every request a Terraform runner makes is signed with
//! that runner's ed25519 key and cannot be replayed. The rules are
//! [`crate::request_auth`]'s, under the runner's own names.

use ssh_key::PrivateKey;

use crate::request_auth::RUNNER;
pub use crate::request_auth::{Keep, MessageParts, SavedNonce, Verifier};

/// Header carrying the base64url SSHSIG.
pub const SIGNATURE_HEADER: &str = RUNNER.signature_header;
/// Header carrying the runner's configured name.
pub const RUNNER_HEADER: &str = RUNNER.name_header;
/// Header carrying the request's Unix time in seconds.
pub const TIMESTAMP_HEADER: &str = RUNNER.timestamp_header;
/// Header carrying the request's single-use nonce.
pub const NONCE_HEADER: &str = RUNNER.nonce_header;

/// The exact bytes a runner signs and the daemon verifies.
pub fn canonical(
    method: &str,
    path: &str,
    body: &[u8],
    job: Option<u64>,
    timestamp: u64,
    nonce: &str,
) -> Vec<u8> {
    RUNNER.canonical(method, path, body, job, timestamp, nonce)
}

/// Signs `message` as a runner; see [`crate::request_auth::Scheme::sign`].
pub fn sign(key: &PrivateKey, message: &[u8]) -> Result<String, String> {
    RUNNER.sign(key, message)
}
