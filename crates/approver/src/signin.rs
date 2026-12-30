// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! How the approver's phone and the web page sign in, once a `[callers]`
//! table turns sign-in on: the rules, apart from the handlers.
//!
//! The phone sends the secret it was given at enrollment on every request.
//! The page takes one tap of a security key and is given a cookie for twelve
//! hours. A sign-in in progress is kept by the visitor, not here: the daemon
//! seals the nonce and its expiry under a key of its own, so a stranger who
//! starts one occupies nothing and writes nothing. What a sign-in signs
//! starts with its own line, so it can never be an approval.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use ssh_key::sha2::{Digest, Sha256};
use webauthn_rs::prelude::CredentialID;

use crate::host::{Duration, SystemTime};
use crate::store::sha256_hex;

/// The phone's headers: its credential id, base64url, and its secret.
pub const DEVICE_HEADER: &str = "shoephone-device";
pub const DEVICE_SECRET_HEADER: &str = "shoephone-device-secret";

/// The first line of what a sign-in signs.
const VERSION_LINE: &str = "shoephone-signin-v1";
/// What a seal is for, under the seal's own signature.
const SEAL_PURPOSE: &str = "shoephone-signin-seal-v1";

/// How long a page's session lasts.
pub const SESSION_TTL: Duration = Duration::from_secs(12 * 60 * 60);
/// Most sessions one device holds; one more ends its own oldest.
pub const MAX_SESSIONS_PER_DEVICE: usize = 8;
/// Most used sign-in nonces remembered. Each takes a security key's
/// signature and lasts two minutes; one more is refused, never forgotten.
pub const MAX_SIGNINS: usize = 64;

/// The challenge a sign-in with `nonce` signs.
pub fn challenge(nonce: &str) -> [u8; 32] {
    crate::scope::challenge_of(format!("{VERSION_LINE}\nnonce={nonce}\n").as_bytes())
}

/// The key a sealed sign-in is signed with. It has no `Debug`, so it is not
/// printed by accident.
#[derive(Clone)]
pub struct SealKey(pub [u8; 32]);

/// What a sealed sign-in holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sealed {
    purpose: String,
    pub nonce: String,
    /// Unix seconds.
    pub expires: u64,
}

/// HMAC-SHA256 (RFC 2104) of `message` under `key`, no longer than a block.
fn hmac(key: &[u8], message: &[u8]) -> [u8; 32] {
    let pad = |byte: u8| {
        let mut block = [byte; 64];
        for (b, k) in block.iter_mut().zip(key) {
            *b ^= k;
        }
        block
    };
    let inner = Sha256::new()
        .chain_update(pad(0x36))
        .chain_update(message)
        .finalize();
    Sha256::new()
        .chain_update(pad(0x5c))
        .chain_update(inner)
        .finalize()
        .into()
}

impl SealKey {
    /// The text the visitor keeps: the nonce and when it expires, signed.
    pub fn seal(&self, nonce: &str, expires: u64) -> String {
        let body = serde_json::to_vec(&Sealed {
            purpose: SEAL_PURPOSE.to_owned(),
            nonce: nonce.to_owned(),
            expires,
        })
        .unwrap_or_default();
        let mac = hmac(&self.0, &body);
        format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(body),
            URL_SAFE_NO_PAD.encode(mac)
        )
    }

    /// What `sealed` holds, if this key sealed it for a sign-in. Its expiry
    /// is the caller's to judge.
    pub fn open(&self, sealed: &str) -> Option<Sealed> {
        let (body, mac) = sealed.split_once('.')?;
        let body = URL_SAFE_NO_PAD.decode(body).ok()?;
        let mac = URL_SAFE_NO_PAD.decode(mac).ok()?;
        if !ct_eq(&hmac(&self.0, &body), &mac) {
            return None;
        }
        serde_json::from_slice::<Sealed>(&body)
            .ok()
            .filter(|s| s.purpose == SEAL_PURPOSE)
    }
}

/// Constant-time byte comparison: XOR every corresponding byte and branch
/// only once, on the accumulated result, so a wrong secret cannot be brute
/// forced a byte at a time by timing how much of it matched.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// One signed-in page. The cookie itself is not kept.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Session {
    pub cookie_sha256: String,
    pub device: CredentialID,
    pub ends: SystemTime,
}

/// A sign-in nonce that has opened its session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsedSignin {
    pub nonce: String,
    /// Unix seconds: when its seal stops opening anyway.
    pub expires: u64,
}

/// Add `session`, ending the same device's oldest ones past the cap. Another
/// device's are never touched.
pub fn add_session(sessions: &mut Vec<Session>, session: Session) {
    let held = sessions.iter().filter(|s| s.device == session.device);
    let mut over = (held.count() + 1).saturating_sub(MAX_SESSIONS_PER_DEVICE);
    sessions.retain(|s| {
        let end_it = over > 0 && s.device == session.device;
        over -= usize::from(end_it);
        !end_it
    });
    sessions.push(session);
}

/// The unexpired session `cookie` opens, if any.
pub fn session<'a>(sessions: &'a [Session], cookie: &str, now: SystemTime) -> Option<&'a Session> {
    let hash = sha256_hex(cookie);
    sessions
        .iter()
        .find(|s| ct_eq(s.cookie_sha256.as_bytes(), hash.as_bytes()))
        .filter(|s| now < s.ends)
}

/// The cookie's name. A `__Host-` cookie can only have been set by this
/// origin over https, so a subdomain cannot plant one.
pub fn cookie_name(secure: bool) -> &'static str {
    if secure {
        "__Host-shoephone"
    } else {
        "shoephone-session"
    }
}

/// The `Set-Cookie` value that hands `value` to the page.
pub fn set_cookie(secure: bool, value: &str) -> String {
    format!(
        "{}={value}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}{}",
        cookie_name(secure),
        SESSION_TTL.as_secs(),
        if secure { "; Secure" } else { "" }
    )
}

/// The session cookie in one `Cookie` header.
pub fn cookie_in(header: &str, secure: bool) -> Option<&str> {
    header
        .split(';')
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == cookie_name(secure))
        .map(|(_, value)| value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::UNIX_EPOCH;

    /// RFC 4231, test cases 1 and 2.
    #[test]
    fn hmac_matches_the_published_vectors() {
        let hex = |b: [u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(
            hex(hmac(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex(hmac(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn a_seal_opens_only_as_it_was_made_and_only_with_its_key() {
        let key = SealKey([7; 32]);
        let sealed = key.seal("abc", 100);
        let open = key.open(&sealed).unwrap();
        assert_eq!((open.nonce.as_str(), open.expires), ("abc", 100));
        assert!(SealKey([8; 32]).open(&sealed).is_none());
        for i in 0..sealed.len() {
            let mut edited = sealed.clone().into_bytes();
            edited[i] = if edited[i] == b'A' { b'B' } else { b'A' };
            let edited = String::from_utf8(edited).unwrap();
            let same = key.open(&edited);
            // The last character of each half carries spare bits.
            assert!(same.is_none() || same.as_ref() == Some(&open), "byte {i}");
        }
    }

    #[test]
    fn a_device_past_the_cap_loses_its_own_oldest_session() {
        let device = |n: u8| CredentialID::from(vec![n; 16]);
        let session = |d: u8, n: usize| Session {
            cookie_sha256: n.to_string(),
            device: device(d),
            ends: UNIX_EPOCH,
        };
        let mut sessions = vec![session(2, 100)];
        for n in 0..MAX_SESSIONS_PER_DEVICE + 2 {
            add_session(&mut sessions, session(1, n));
        }
        let held: Vec<&str> = sessions.iter().map(|s| s.cookie_sha256.as_str()).collect();
        assert_eq!(held.len(), MAX_SESSIONS_PER_DEVICE + 1);
        assert_eq!(&held[..2], ["100", "2"]);
    }

    #[test]
    fn ct_eq_is_exact() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(!ct_eq(b"", b"a"));
        assert!(ct_eq(b"", b""));
    }

    #[test]
    fn a_sign_in_challenge_is_its_own() {
        let nonce = "a".repeat(64);
        let expected = format!("shoephone-signin-v1\nnonce={nonce}\n");
        assert_eq!(
            challenge(&nonce),
            crate::scope::challenge_of(expected.as_bytes())
        );
    }

    #[test]
    fn the_cookie_is_read_by_its_own_name() {
        let header = "a=1; __Host-shoephone=xyz; shoephone-session=plain";
        assert_eq!(cookie_in(header, true), Some("xyz"));
        assert_eq!(cookie_in(header, false), Some("plain"));
        assert_eq!(cookie_in("other=1", true), None);
        assert!(set_cookie(true, "v").ends_with("; Secure"));
        assert!(!set_cookie(false, "v").contains("Secure"));
    }
}
