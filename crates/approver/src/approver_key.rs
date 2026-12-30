// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! An approver's public key in the text form a runner's configuration takes.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::scope::challenge_of;

/// Bytes in an uncompressed P-256 point: `0x04 || x || y`.
const POINT_LEN: usize = 65;

/// The public key text for an uncompressed P-256 point with coordinates `x`
/// and `y`, as `[approvers.<handle>] public_key` takes it: URL-safe base64,
/// no padding, of `0x04 || x || y`. `None` unless each is 32 bytes.
pub fn public_key_text(x: &[u8], y: &[u8]) -> Option<String> {
    Some(URL_SAFE_NO_PAD.encode(point(x, y)?))
}

fn point(x: &[u8], y: &[u8]) -> Option<[u8; POINT_LEN]> {
    if x.len() != 32 || y.len() != 32 {
        return None;
    }
    let mut point = [0u8; POINT_LEN];
    point[0] = 0x04;
    point[1..33].copy_from_slice(x);
    point[33..].copy_from_slice(y);
    Some(point)
}

/// What a person compares a key by, and what the app shows for its own: the
/// first 16 bytes of the point's SHA-256, as eight groups of four lowercase
/// hex digits.
pub fn fingerprint(point: &[u8; POINT_LEN]) -> String {
    let digest = challenge_of(point);
    let groups: Vec<String> = digest[..16]
        .chunks(2)
        .map(|g| format!("{:02x}{:02x}", g[0], g[1]))
        .collect();
    groups.join(" ")
}

/// One `[approvers.<table>]` table for a runner's configuration, under its
/// key's fingerprint. The comment proves nothing, since whoever writes the
/// table writes it; what counts is the fingerprint the runner computes.
pub fn approver_table(table: &str, credential_id: &str, x: &[u8], y: &[u8]) -> Option<String> {
    let point = point(x, y)?;
    Some(format!(
        "# fingerprint, as the daemon states it: {}\n\
         [approvers.{table}]\ncredential_id = \"{credential_id}\"\npublic_key = \"{}\"\n",
        fingerprint(&point),
        URL_SAFE_NO_PAD.encode(point)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Vectors {
        vectors: Vec<Vector>,
    }

    #[derive(serde::Deserialize)]
    struct Vector {
        name: String,
        point_hex: String,
        fingerprint: String,
    }

    /// The app's file, byte for byte.
    fn vectors() -> Vec<([u8; POINT_LEN], Vector)> {
        let file = include_str!("../../../tests/fixtures/approver-key-vectors.json");
        let file: Vectors = serde_json::from_str(file).unwrap();
        file.vectors
            .into_iter()
            .map(|v| {
                let point: Vec<u8> = (0..v.point_hex.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&v.point_hex[i..i + 2], 16).unwrap())
                    .collect();
                (point.try_into().unwrap(), v)
            })
            .collect()
    }

    #[test]
    fn every_fingerprint_vector_matches() {
        let all = vectors();
        assert!(all.len() >= 2);
        for (point, v) in all {
            assert_eq!(fingerprint(&point), v.fingerprint, "{}", v.name);
        }
    }

    #[test]
    fn an_exported_table_with_its_comment_still_parses() {
        let (point, v) = vectors().remove(0);
        let text = approver_table("1a2b3c4d", "AQID", &point[1..33], &point[33..]).unwrap();
        assert_eq!(
            text.lines().next().unwrap(),
            format!("# fingerprint, as the daemon states it: {}", v.fingerprint)
        );
        let parsed: toml::Table = toml::from_str(&text).unwrap();
        let table = &parsed["approvers"]["1a2b3c4d"];
        assert_eq!(table["credential_id"].as_str(), Some("AQID"));
        assert_eq!(
            table["public_key"].as_str(),
            public_key_text(&point[1..33], &point[33..]).as_deref()
        );
        assert_eq!(table.as_table().unwrap().len(), 2);
        assert_eq!(
            approver_table("x", "AQID", &point[1..32], &point[33..]),
            None
        );
    }
}
