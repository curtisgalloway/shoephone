// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! Signed requests: who a runner or a caller is. Each of them signs every
//! request with an ed25519 key of its own, and it cannot be replayed.
//!
//! The signer signs a canonical rendering of the request (a first line that
//! says which of the two it is, then method, path, body hash, job,
//! timestamp, nonce) as an SSHSIG in a namespace of that kind, so a signature
//! made for any other purpose, such as a login challenge, never verifies
//! here, and a runner's never passes for a caller's or the reverse. The
//! daemon keeps a key table for each kind.
//!
//! The daemon checks that the signer is known, that the timestamp is within
//! 60 s of its clock and that the signature verifies, and only then that the
//! nonce is new. For a runner the time is checked before the signature; a
//! caller is told that the clocks differ only once its signature holds. A
//! caller's name is not a secret: the daemon reads a body only for a name it
//! knows, and a stranger can see that. A nonce is recorded only after
//! the signature verifies, so a sender without a key cannot fill the cache,
//! or change it at all. [`Verifier::check`] is the part that changes nothing,
//! and needs no lock.
//!
//! The nonces of calls that change something are saved by the daemon, so
//! that one is refused if it is replayed after a restart (see [`Keep`]).

use crate::host::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::collections::{BTreeMap, VecDeque};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use ssh_key::sha2::{Digest, Sha256};
use ssh_key::{HashAlg, LineEnding, PrivateKey, PublicKey, SshSig};

use crate::grant::Refusal;

/// What tells one kind of signer's requests from the other's.
#[derive(Debug, PartialEq, Eq)]
pub struct Scheme {
    /// The first line of the signed text.
    first_line: &'static str,
    /// The SSHSIG namespace.
    namespace: &'static str,
    /// Header carrying the signer's configured name.
    pub name_header: &'static str,
    /// Header carrying the base64url SSHSIG.
    pub signature_header: &'static str,
    /// Header carrying the request's Unix time in seconds.
    pub timestamp_header: &'static str,
    /// Header carrying the request's single-use nonce.
    pub nonce_header: &'static str,
    /// Whether a timestamp out of range is refused only after the signature
    /// has verified.
    time_after_signature: bool,
}

/// A Terraform runner's requests.
pub const RUNNER: Scheme = Scheme {
    first_line: "shoephone-runner-v1",
    namespace: "shoephone-runner",
    name_header: "shoephone-runner",
    signature_header: "shoephone-runner-signature",
    timestamp_header: "shoephone-runner-timestamp",
    nonce_header: "shoephone-runner-nonce",
    time_after_signature: false,
};

/// A caller's requests: the CLI's, or another service's.
pub const CALLER: Scheme = Scheme {
    first_line: "shoephone-caller-v1",
    namespace: "shoephone-caller",
    name_header: "shoephone-caller",
    signature_header: "shoephone-caller-signature",
    timestamp_header: "shoephone-caller-timestamp",
    nonce_header: "shoephone-caller-nonce",
    time_after_signature: true,
};

impl Scheme {
    /// The exact bytes a signer of this kind signs and the daemon verifies.
    pub fn canonical(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        job: Option<u64>,
        timestamp: u64,
        nonce: &str,
    ) -> Vec<u8> {
        let first = self.first_line;
        let digest: String = Sha256::digest(body)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let job = job.map_or_else(|| "-".to_owned(), |j| j.to_string());
        format!("{first}\n{method}\n{path}\n{digest}\n{job}\n{timestamp}\n{nonce}\n").into_bytes()
    }

    /// Signs `message`, returning the SSHSIG as PEM then base64url, which is
    /// one line and header-safe.
    pub fn sign(&self, key: &PrivateKey, message: &[u8]) -> Result<String, String> {
        let sig = key
            .sign(self.namespace, HashAlg::Sha512, message)
            .map_err(|e| format!("signing: {e}"))?;
        let pem = sig
            .to_pem(LineEnding::LF)
            .map_err(|e| format!("encoding signature: {e}"))?;
        Ok(URL_SAFE_NO_PAD.encode(pem.as_bytes()))
    }
}

/// How far a request's timestamp may be from the daemon's clock.
const MAX_SKEW_SECS: u64 = 60;
/// How long a nonce is remembered. A timestamp stays valid for up to
/// 2 x 60 s of real time (recorded at its early edge, replayed at its late
/// edge), plus 1 s because the skew check floors the clock to whole
/// seconds; 130 s leaves slack beyond that, so a nonce cannot be evicted
/// while its timestamp is still acceptable.
const NONCE_TTL: Duration = Duration::from_secs(130);
/// Longest nonce accepted, checked before any cryptography.
const MAX_NONCE_LEN: usize = 128;
/// Most nonces held at once; past it the cache refuses rather than grows.
const MAX_NONCES: usize = 10_000;

/// The pieces of a request that [`Scheme::canonical`] covers, in its argument order.
pub type MessageParts<'a> = (&'a str, &'a str, &'a [u8], Option<u64>, u64, &'a str);

/// Whether a request's nonce is to outlive the process.
///
/// `Memory` is for `/api/runner/poll` and every `GET`, which a runner sends
/// every few seconds and which would otherwise write the state each time. A
/// restart forgets those, so one of them can be replayed for as long as its
/// timestamp is accepted (60 s), by someone who saw the signed request as it
/// was sent. What it gets back is what that request's own reply carried, or
/// for a poll the job waiting for the runner now, which the runner is handed
/// again on its next poll. Neither approves, claims or ends anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keep {
    Memory,
    Saved,
}

/// A nonce as it is saved. The daemon saves each kind's nonces apart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedNonce {
    /// The signer's name: the runner's, or the caller's.
    pub runner: String,
    pub nonce: String,
    /// The wall time it was recorded.
    pub at: SystemTime,
}

/// Checks one kind of signer's signatures and remembers its recent nonces.
#[derive(Debug)]
pub struct Verifier {
    scheme: &'static Scheme,
    keys: BTreeMap<String, PublicKey>,
    /// (monotonic and wall time recorded, "runner\nnonce", whether it is
    /// saved), oldest first. An entry is evicted only when both clocks say
    /// it is older than `NONCE_TTL`, so a jump of either clock cannot evict
    /// it early.
    seen: VecDeque<(Instant, SystemTime, String, Keep)>,
}

impl Verifier {
    /// For the runners whose keys are `keys`.
    pub fn new(keys: BTreeMap<String, PublicKey>) -> Self {
        Self::of(&RUNNER, keys)
    }

    /// For the callers whose keys are `keys`.
    pub fn callers(keys: BTreeMap<String, PublicKey>) -> Self {
        Self::of(&CALLER, keys)
    }

    fn of(scheme: &'static Scheme, keys: BTreeMap<String, PublicKey>) -> Self {
        Self {
            scheme,
            keys,
            seen: VecDeque::new(),
        }
    }

    /// Which kind of signer this checks.
    pub fn scheme(&self) -> &'static Scheme {
        self.scheme
    }

    /// Whether `name` has a key here.
    pub fn knows(&self, name: &str) -> bool {
        self.keys.contains_key(name)
    }

    /// The nonces a restart must still refuse, at most [`MAX_NONCES`].
    pub fn saved(&self) -> Vec<SavedNonce> {
        self.seen
            .iter()
            .filter(|(_, _, _, keep)| *keep == Keep::Saved)
            .filter_map(|(_, wall, tag, _)| {
                let (runner, nonce) = tag.split_once('\n')?;
                Some(SavedNonce {
                    runner: runner.to_owned(),
                    nonce: nonce.to_owned(),
                    at: *wall,
                })
            })
            .collect()
    }

    /// Take up saved nonces, but for those recorded more than [`NONCE_TTL`]
    /// ago, whose requests are too old to be accepted whatever this
    /// remembers; without that a daemon restarted often would never forget
    /// one. The rest keep the wall time they were recorded at, and one from
    /// the future counts as recorded now. The monotonic clock starts over,
    /// so within this process each is held at least [`NONCE_TTL`] more.
    /// Returns how many were left out. Call it once, on a fresh instance.
    pub fn restore(
        &mut self,
        now: SystemTime,
        now_mono: Instant,
        nonces: Vec<SavedNonce>,
    ) -> usize {
        let saved = nonces.len();
        self.seen.extend(
            nonces
                .into_iter()
                .filter(|n| {
                    now.duration_since(n.at)
                        .map_or(true, |age| age <= NONCE_TTL)
                })
                .take(MAX_NONCES)
                .map(|n| {
                    let tag = format!("{}\n{}", n.runner, n.nonce);
                    (now_mono, n.at.min(now), tag, Keep::Saved)
                }),
        );
        saved - self.seen.len()
    }

    /// Verifies one request: [`Verifier::check`], then [`Verifier::record`].
    pub fn verify(
        &mut self,
        now: SystemTime,
        now_mono: Instant,
        name: &str,
        signature: &str,
        parts: MessageParts<'_>,
        keep: Keep,
    ) -> Result<(), Refusal> {
        self.check(now, name, signature, parts)?;
        self.record(now, now_mono, name, parts.5, keep)
    }

    /// Everything about a request but whether its nonce is new. It changes
    /// nothing. `WrongRunner` for an unknown signer, a malformed or invalid
    /// signature; `StaleSignature` for a timestamp outside the window.
    pub fn check(
        &self,
        now: SystemTime,
        name: &str,
        signature: &str,
        parts: MessageParts<'_>,
    ) -> Result<(), Refusal> {
        let (method, path, body, job, timestamp, nonce) = parts;
        let now_secs = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());

        let key = self.keys.get(name).ok_or(Refusal::WrongRunner)?;
        let stale = now_secs.abs_diff(timestamp) > MAX_SKEW_SECS;
        if stale && !self.scheme.time_after_signature {
            return Err(Refusal::StaleSignature);
        }
        // The nonce is one line of the canonical text; a newline in it
        // would let one request's bytes read as another's.
        if nonce.is_empty()
            || nonce.len() > MAX_NONCE_LEN
            || nonce.contains('\n')
            || method.contains('\n')
            || path.contains('\n')
        {
            return Err(Refusal::WrongRunner);
        }
        let pem = URL_SAFE_NO_PAD
            .decode(signature)
            .map_err(|_| Refusal::WrongRunner)?;
        let sig = SshSig::from_pem(pem).map_err(|_| Refusal::WrongRunner)?;
        let message = self
            .scheme
            .canonical(method, path, body, job, timestamp, nonce);
        key.verify(self.scheme.namespace, &message, &sig)
            .map_err(|_| Refusal::WrongRunner)?;
        if stale {
            return Err(Refusal::StaleSignature);
        }
        Ok(())
    }

    /// Remember the nonce of a request that [`Verifier::check`] passed, so
    /// that a call no signer made changes nothing here. `StaleSignature` for
    /// a replayed nonce or a full cache.
    pub fn record(
        &mut self,
        now: SystemTime,
        now_mono: Instant,
        name: &str,
        nonce: &str,
        keep: Keep,
    ) -> Result<(), Refusal> {
        while self.seen.front().is_some_and(|(mono, wall, _, _)| {
            now_mono.saturating_duration_since(*mono) > NONCE_TTL
                && now.duration_since(*wall).is_ok_and(|age| age > NONCE_TTL)
        }) {
            self.seen.pop_front();
        }
        let tag = format!("{name}\n{nonce}");
        if self.seen.iter().any(|(_, _, t, _)| *t == tag) || self.seen.len() >= MAX_NONCES {
            return Err(Refusal::StaleSignature);
        }
        self.seen.push_back((now_mono, now, tag, keep));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use ssh_key::Algorithm;
    use ssh_key::rand_core::OsRng;

    use super::*;
    use crate::runner_auth::{canonical, sign};

    fn key() -> PrivateKey {
        PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap()
    }

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    #[allow(clippy::disallowed_methods)] // a test needs some instant to start from
    fn mono(secs: u64) -> Instant {
        static BASE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        *BASE.get_or_init(Instant::now) + Duration::from_secs(secs.saturating_sub(NOW))
    }

    const NOW: u64 = 1_800_000_000;

    fn verifier(runners: &[(&str, &PrivateKey)]) -> Verifier {
        Verifier::new(
            runners
                .iter()
                .map(|(n, k)| ((*n).to_owned(), k.public_key().clone()))
                .collect(),
        )
    }

    fn signed(k: &PrivateKey, body: &[u8], ts: u64, nonce: &str) -> String {
        sign(
            k,
            &canonical("POST", "/api/runner/jobs", body, Some(7), ts, nonce),
        )
        .unwrap()
    }

    fn parts<'a>(body: &'a [u8], ts: u64, nonce: &'a str) -> MessageParts<'a> {
        ("POST", "/api/runner/jobs", body, Some(7), ts, nonce)
    }

    #[test]
    fn a_runner_signature_is_not_a_callers_and_a_callers_is_not_a_runners() {
        let key = key();
        let keys = BTreeMap::from([("same".to_owned(), key.public_key().clone())]);
        let runner = Verifier::new(keys.clone());
        let caller = Verifier::callers(keys);
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        for (signed_as, takes, other) in [(&RUNNER, &runner, &caller), (&CALLER, &caller, &runner)]
        {
            let message = signed_as.canonical("POST", "/api/kill", b"{}", None, 1_000, "n");
            let signature = signed_as.sign(&key, &message).unwrap();
            let parts = ("POST", "/api/kill", &b"{}"[..], None, 1_000, "n");
            assert_eq!(takes.check(now, "same", &signature, parts), Ok(()));
            assert_eq!(
                other.check(now, "same", &signature, parts),
                Err(Refusal::WrongRunner)
            );
        }
    }

    #[test]
    fn canonical_format_is_exact() {
        let got = canonical("GET", "/x", b"", None, 5, "n1");
        let want = "shoephone-runner-v1\nGET\n/x\n\
            e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n-\n5\nn1\n";
        assert_eq!(String::from_utf8(got).unwrap(), want);
    }

    #[test]
    fn signed_request_verifies() {
        let k = key();
        let mut v = verifier(&[("r1", &k)]);
        let sig = signed(&k, b"{}", NOW, "n1");
        assert!(!sig.contains(['\n', ' ']));
        assert_eq!(
            v.verify(
                at(NOW),
                mono(NOW),
                "r1",
                &sig,
                parts(b"{}", NOW, "n1"),
                Keep::Memory
            ),
            Ok(())
        );
    }

    #[test]
    fn tampered_body_is_refused() {
        let k = key();
        let mut v = verifier(&[("r1", &k)]);
        let sig = signed(&k, b"{}", NOW, "n1");
        assert_eq!(
            v.verify(
                at(NOW),
                mono(NOW),
                "r1",
                &sig,
                parts(b"{\"x\":1}", NOW, "n1"),
                Keep::Memory
            ),
            Err(Refusal::WrongRunner)
        );
    }

    #[test]
    fn replayed_nonce_is_refused() {
        let k = key();
        let mut v = verifier(&[("r1", &k)]);
        let sig = signed(&k, b"{}", NOW, "n1");
        assert_eq!(
            v.verify(
                at(NOW),
                mono(NOW),
                "r1",
                &sig,
                parts(b"{}", NOW, "n1"),
                Keep::Memory
            ),
            Ok(())
        );
        assert_eq!(
            v.verify(
                at(NOW + 5),
                mono(NOW + 5),
                "r1",
                &sig,
                parts(b"{}", NOW, "n1"),
                Keep::Memory
            ),
            Err(Refusal::StaleSignature)
        );
    }

    #[test]
    fn old_timestamp_is_refused() {
        let k = key();
        let mut v = verifier(&[("r1", &k)]);
        let old = signed(&k, b"{}", NOW - 61, "n1");
        assert_eq!(
            v.verify(
                at(NOW),
                mono(NOW),
                "r1",
                &old,
                parts(b"{}", NOW - 61, "n1"),
                Keep::Memory
            ),
            Err(Refusal::StaleSignature)
        );
        let future = signed(&k, b"{}", NOW + 61, "n2");
        assert_eq!(
            v.verify(
                at(NOW),
                mono(NOW),
                "r1",
                &future,
                parts(b"{}", NOW + 61, "n2"),
                Keep::Memory
            ),
            Err(Refusal::StaleSignature)
        );
        let edge = signed(&k, b"{}", NOW - 60, "n3");
        assert_eq!(
            v.verify(
                at(NOW),
                mono(NOW),
                "r1",
                &edge,
                parts(b"{}", NOW - 60, "n3"),
                Keep::Memory
            ),
            Ok(())
        );
    }

    #[test]
    fn other_runners_key_is_refused() {
        let (k1, k2) = (key(), key());
        let mut v = verifier(&[("r1", &k1), ("r2", &k2)]);
        let sig = signed(&k2, b"{}", NOW, "n1");
        assert_eq!(
            v.verify(
                at(NOW),
                mono(NOW),
                "r1",
                &sig,
                parts(b"{}", NOW, "n1"),
                Keep::Memory
            ),
            Err(Refusal::WrongRunner)
        );
        assert_eq!(
            v.verify(
                at(NOW),
                mono(NOW),
                "nobody",
                &sig,
                parts(b"{}", NOW, "n1"),
                Keep::Memory
            ),
            Err(Refusal::WrongRunner)
        );
    }

    #[test]
    fn signature_from_another_namespace_is_refused() {
        let k = key();
        let mut v = verifier(&[("r1", &k)]);
        let msg = canonical("POST", "/api/runner/jobs", b"{}", Some(7), NOW, "n1");
        let pem = k
            .sign("file", HashAlg::Sha512, &msg)
            .unwrap()
            .to_pem(LineEnding::LF)
            .unwrap();
        let sig = URL_SAFE_NO_PAD.encode(pem.as_bytes());
        assert_eq!(
            v.verify(
                at(NOW),
                mono(NOW),
                "r1",
                &sig,
                parts(b"{}", NOW, "n1"),
                Keep::Memory
            ),
            Err(Refusal::WrongRunner)
        );
    }

    #[test]
    fn bad_signature_does_not_burn_the_nonce() {
        let k = key();
        let mut v = verifier(&[("r1", &k)]);
        assert_eq!(
            v.verify(
                at(NOW),
                mono(NOW),
                "r1",
                "bogus",
                parts(b"{}", NOW, "n1"),
                Keep::Memory
            ),
            Err(Refusal::WrongRunner)
        );
        assert!(v.seen.is_empty());
        let sig = signed(&k, b"{}", NOW, "n1");
        assert_eq!(
            v.verify(
                at(NOW),
                mono(NOW),
                "r1",
                &sig,
                parts(b"{}", NOW, "n1"),
                Keep::Memory
            ),
            Ok(())
        );
    }

    #[test]
    fn nonces_expire_and_the_cache_is_bounded() {
        let k = key();
        let mut v = verifier(&[("r1", &k)]);
        let sig = signed(&k, b"{}", NOW, "n1");
        assert_eq!(
            v.verify(
                at(NOW),
                mono(NOW),
                "r1",
                &sig,
                parts(b"{}", NOW, "n1"),
                Keep::Memory
            ),
            Ok(())
        );
        let later = signed(&k, b"{}", NOW + 200, "n2");
        assert_eq!(
            v.verify(
                at(NOW + 200),
                mono(NOW + 200),
                "r1",
                &later,
                parts(b"{}", NOW + 200, "n2"),
                Keep::Memory
            ),
            Ok(())
        );
        assert_eq!(v.seen.len(), 1, "the old nonce is dropped on verify");

        for i in v.seen.len()..MAX_NONCES {
            v.seen.push_back((
                mono(NOW + 200),
                at(NOW + 200),
                format!("r1\nfill{i}"),
                Keep::Memory,
            ));
        }
        let full = signed(&k, b"{}", NOW + 200, "n3");
        assert_eq!(
            v.verify(
                at(NOW + 200),
                mono(NOW + 200),
                "r1",
                &full,
                parts(b"{}", NOW + 200, "n3"),
                Keep::Memory
            ),
            Err(Refusal::StaleSignature)
        );
        assert_eq!(v.seen.len(), MAX_NONCES);
    }

    #[test]
    fn non_canonical_base64_is_refused() {
        let k = key();
        let mut v = verifier(&[("r1", &k)]);
        let sig = signed(&k, b"{}", NOW, "n1");
        let last = sig.chars().last().unwrap();
        let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let other = alphabet
            .chars()
            .find(|c| {
                *c != last
                    && URL_SAFE_NO_PAD
                        .decode(format!("{}{c}", &sig[..sig.len() - 1]))
                        .is_err()
            })
            .expect("a differing tail with non-zero trailing bits");
        let tampered = format!("{}{other}", &sig[..sig.len() - 1]);
        assert_eq!(
            v.verify(
                at(NOW),
                mono(NOW),
                "r1",
                &tampered,
                parts(b"{}", NOW, "n1"),
                Keep::Memory
            ),
            Err(Refusal::WrongRunner)
        );
        assert!(URL_SAFE_NO_PAD.decode("QR").is_err());
        assert!(URL_SAFE_NO_PAD.decode("QQ").is_ok());
    }

    #[test]
    fn newline_in_method_or_path_and_long_nonce_are_refused() {
        let k = key();
        let mut v = verifier(&[("r1", &k)]);
        let sig = signed(&k, b"{}", NOW, "n1");
        assert_eq!(
            v.verify(
                at(NOW),
                mono(NOW),
                "r1",
                &sig,
                ("POST\nX", "/p", b"{}", Some(7), NOW, "n1"),
                Keep::Memory
            ),
            Err(Refusal::WrongRunner)
        );
        assert_eq!(
            v.verify(
                at(NOW),
                mono(NOW),
                "r1",
                &sig,
                ("POST", "/p\nX", b"{}", Some(7), NOW, "n1"),
                Keep::Memory
            ),
            Err(Refusal::WrongRunner)
        );
        let long = "n".repeat(MAX_NONCE_LEN + 1);
        let sig = signed(&k, b"{}", NOW, &long);
        assert_eq!(
            v.verify(
                at(NOW),
                mono(NOW),
                "r1",
                &sig,
                parts(b"{}", NOW, &long),
                Keep::Memory
            ),
            Err(Refusal::WrongRunner)
        );
        let ok = "n".repeat(MAX_NONCE_LEN);
        let sig = signed(&k, b"{}", NOW, &ok);
        assert_eq!(
            v.verify(
                at(NOW),
                mono(NOW),
                "r1",
                &sig,
                parts(b"{}", NOW, &ok),
                Keep::Memory
            ),
            Ok(())
        );
    }

    #[test]
    fn wall_clock_jump_does_not_evict_nonces() {
        let k = key();
        let mut v = verifier(&[("r1", &k)]);
        let sig = signed(&k, b"{}", NOW, "n1");
        assert_eq!(
            v.verify(
                at(NOW),
                mono(NOW),
                "r1",
                &sig,
                parts(b"{}", NOW, "n1"),
                Keep::Memory
            ),
            Ok(())
        );
        let sig2 = signed(&k, b"{}", NOW + 500, "n2");
        assert_eq!(
            v.verify(
                at(NOW + 500),
                mono(NOW + 1),
                "r1",
                &sig2,
                parts(b"{}", NOW + 500, "n2"),
                Keep::Memory
            ),
            Ok(())
        );
        assert_eq!(v.seen.len(), 2, "wall clock jumped, monotonic did not");
        assert_eq!(
            v.verify(
                at(NOW),
                mono(NOW + 2),
                "r1",
                &sig,
                parts(b"{}", NOW, "n1"),
                Keep::Memory
            ),
            Err(Refusal::StaleSignature)
        );
    }

    #[test]
    fn replay_at_window_edge_with_subsecond_clocks_is_refused() {
        let k = key();
        let mut v = verifier(&[("r1", &k)]);
        let ms = |m: u64| Duration::from_millis(m);
        let base = mono(NOW);
        let sig = signed(&k, b"{}", NOW, "n1");
        let first_wall = UNIX_EPOCH + Duration::from_secs(NOW - 60);
        assert_eq!(
            v.verify(
                first_wall,
                base,
                "r1",
                &sig,
                parts(b"{}", NOW, "n1"),
                Keep::Memory
            ),
            Ok(())
        );
        let late_wall = UNIX_EPOCH + Duration::from_secs(NOW + 60) + ms(500);
        assert_eq!(
            v.verify(
                late_wall,
                base + ms(120_500),
                "r1",
                &sig,
                parts(b"{}", NOW, "n1"),
                Keep::Memory
            ),
            Err(Refusal::StaleSignature)
        );
    }

    #[test]
    fn wall_clock_step_back_does_not_evict_nonces() {
        let k = key();
        let mut v = verifier(&[("r1", &k)]);
        let sig = signed(&k, b"{}", NOW, "n1");
        assert_eq!(
            v.verify(
                at(NOW),
                mono(NOW),
                "r1",
                &sig,
                parts(b"{}", NOW, "n1"),
                Keep::Memory
            ),
            Ok(())
        );
        assert_eq!(
            v.verify(
                at(NOW - 30),
                mono(NOW + 140),
                "r1",
                &sig,
                parts(b"{}", NOW, "n1"),
                Keep::Memory
            ),
            Err(Refusal::StaleSignature)
        );
        assert_eq!(v.seen.len(), 1);
    }

    #[test]
    fn saved_nonces_are_refused_by_the_next_instance() {
        let k = key();
        let mut v = verifier(&[("r1", &k)]);
        for (nonce, keep) in [("n1", Keep::Saved), ("n2", Keep::Memory)] {
            let sig = signed(&k, b"{}", NOW, nonce);
            v.verify(
                at(NOW),
                mono(NOW),
                "r1",
                &sig,
                parts(b"{}", NOW, nonce),
                keep,
            )
            .unwrap();
        }
        let saved = v.saved();
        assert_eq!(saved.len(), 1);
        let mut next = verifier(&[("r1", &k)]);
        next.restore(at(NOW + 1), mono(NOW + 1), saved);
        let again = |v: &mut Verifier, nonce| {
            let sig = signed(&k, b"{}", NOW, nonce);
            v.verify(
                at(NOW + 2),
                mono(NOW + 2),
                "r1",
                &sig,
                parts(b"{}", NOW, nonce),
                Keep::Saved,
            )
        };
        assert_eq!(again(&mut next, "n1"), Err(Refusal::StaleSignature));
        assert_eq!(again(&mut next, "n2"), Ok(()));
    }

    /// One saved call by `v` at `now`.
    fn call(v: &mut Verifier, k: &PrivateKey, now: u64, nonce: &str) -> Result<(), Refusal> {
        let sig = signed(k, b"{}", now, nonce);
        v.verify(
            at(now),
            mono(now),
            "r1",
            &sig,
            parts(b"{}", now, nonce),
            Keep::Saved,
        )
    }

    /// A daemon that restarts more often than the nonce lifetime still
    /// forgets old nonces, and still refuses a replay of a recent one.
    #[test]
    fn saved_nonces_age_across_restarts() {
        let k = key();
        let mut saved = Vec::new();
        for life in 0..10 {
            let now = NOW + life * 60;
            let mut v = verifier(&[("r1", &k)]);
            v.restore(at(now), mono(now), saved);
            if life > 0 {
                let last = format!("n{}", life - 1);
                let sig = signed(&k, b"{}", now - 60, &last);
                let replay = v.verify(
                    at(now),
                    mono(now),
                    "r1",
                    &sig,
                    parts(b"{}", now - 60, &last),
                    Keep::Saved,
                );
                assert_eq!(replay, Err(Refusal::StaleSignature), "life {life}");
            }
            call(&mut v, &k, now, &format!("n{life}")).unwrap();
            saved = v.saved();
            assert!(saved.len() <= 3, "life {life}: {}", saved.len());
        }
    }

    #[test]
    fn a_saved_nonce_from_the_future_counts_as_recorded_now() {
        let k = key();
        let mut v = verifier(&[("r1", &k)]);
        let ahead = SavedNonce {
            runner: "r1".into(),
            nonce: "n1".into(),
            at: at(NOW + 1000),
        };
        let old = SavedNonce {
            nonce: "n2".into(),
            at: at(NOW - 131),
            ..ahead.clone()
        };
        assert_eq!(v.restore(at(NOW), mono(NOW), vec![ahead, old]), 1);
        let saved = v.saved();
        assert_eq!(saved.len(), 1);
        assert_eq!((saved[0].nonce.as_str(), saved[0].at), ("n1", at(NOW)));
    }

    #[test]
    fn a_call_without_a_key_changes_nothing() {
        let k = key();
        let mut v = verifier(&[("r1", &k)]);
        let sig = signed(&k, b"{}", NOW, "n1");
        v.verify(
            at(NOW),
            mono(NOW),
            "r1",
            &sig,
            parts(b"{}", NOW, "n1"),
            Keep::Saved,
        )
        .unwrap();
        let later = v.verify(
            at(NOW + 500),
            mono(NOW + 500),
            "r1",
            "bogus",
            parts(b"{}", NOW + 500, "n2"),
            Keep::Saved,
        );
        assert_eq!(later, Err(Refusal::WrongRunner));
        assert_eq!(v.saved().len(), 1, "not even an old nonce is dropped");
    }
}
