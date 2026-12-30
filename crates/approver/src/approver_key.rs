// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! An approver's public key in the text form a runner's configuration takes.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// Bytes in an uncompressed P-256 point: `0x04 || x || y`.
const POINT_LEN: usize = 65;

/// The public key text for an uncompressed P-256 point with coordinates `x`
/// and `y`, as `[approvers.<handle>] public_key` takes it: URL-safe base64,
/// no padding, of `0x04 || x || y`. `None` unless each is 32 bytes.
pub fn public_key_text(x: &[u8], y: &[u8]) -> Option<String> {
    if x.len() != 32 || y.len() != 32 {
        return None;
    }
    let mut point = Vec::with_capacity(POINT_LEN);
    point.push(0x04);
    point.extend_from_slice(x);
    point.extend_from_slice(y);
    Some(URL_SAFE_NO_PAD.encode(point))
}
