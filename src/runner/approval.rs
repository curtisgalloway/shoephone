// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The runner's own check of the approver's signature on a recipe job.
//!
//! The daemon says a job was approved and hands over the approver's WebAuthn
//! assertion with the claim. Nothing the daemon says is believed here. The
//! runner rebuilds the signed bytes from the scope it submitted, with the
//! runner nonce it drew, and accepts the assertion only if a device key in
//! its own configuration signed the SHA-256 of exactly those bytes, for the
//! configured relying party and origin, with the user present.
//!
//! **What this proves, and what it does not.** It proves that a listed
//! device signed these exact bytes for this job. A daemon that only says
//! "approved", or that hands over a signature for anything else, gets
//! nothing run. It does not prove what the person was shown when they
//! approved. The web approve page is served by the daemon, at the very
//! origin this check accepts, so a daemon under someone else's control can
//! file a request of its own, let the runner build a true scope for it, and
//! show the approver one request while the key signs another. One tap then
//! yields an approval that passes every check here. What narrows this is an
//! approver with its own display code that the daemon does not serve (the
//! app, once it handles recipes), which recomputes the challenge from what
//! it shows. Until then, "a daemon under someone else's control can refuse
//! work or lose results, and nothing more" does not hold for recipes.
//!
//! The check is done directly with one ES256 verification from `ring`,
//! which every binary already carries for TLS, and not through
//! `webauthn-rs`: that library verifies only against ceremony state it made
//! itself, and wants a device's whole stored record where the runner should
//! hold a public key and nothing else.
//!
//! What is checked, in this order, and what each refusal is called:
//!
//! 1. An approval came with the claim, and this runner lists a device.
//! 2. Every field decodes and is no larger than a real one can be.
//! 3. The credential id is one this runner lists.
//! 4. The signature over `authenticator data || SHA-256(client data)`
//!    verifies against that device's key. Everything read after this point
//!    is therefore the device's own statement.
//! 5. The authenticator data names this relying party, has the user-present
//!    flag set, and, unless the configuration allows them, neither backup
//!    flag (a synced passkey).
//! 6. The client data is an assertion (`webauthn.get`), from a listed
//!    origin, not cross-origin, over the challenge computed here.
//!
//! Before any of that the runner checks the approval's age on its own
//! clocks ([`Approvers::too_old`]): a daemon cannot hold a real approval
//! and release it hours later, across a suspend of the runner's machine
//! included.
//!
//! Not checked, and why:
//!
//! - **User verification** (a PIN or biometric) is not required, as the
//!   daemon does not require it: a hardware key with no PIN set sends only
//!   user presence, and it is a supported approver.
//! - **The signature counter** is ignored. The runner sees only recipe
//!   approvals, so a counter it kept would lag the daemon's, and many
//!   authenticators always send zero. What stops a replay is stronger: the
//!   challenge holds a 256-bit nonce this runner drew for one job and
//!   spends once (see [`crate::runner::journal::NonceRecord`]).

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use serde::Deserialize;

use crate::api::ApprovalWire;
use crate::runner::config::{ApprovalConfig, ApproverConfig};
use crate::scope::{RecipeScope, challenge_of};

/// The user-present flag of the authenticator data.
const FLAG_USER_PRESENT: u8 = 0x01;
/// The backup-eligible and backup-state flags: either one means the
/// credential may be synced between devices.
const FLAG_BACKUP_ELIGIBLE: u8 = 0x08;
const FLAG_BACKUP_STATE: u8 = 0x10;

/// The longest credential id WebAuthn allows.
const MAX_CREDENTIAL_ID: usize = 1023;
/// The largest authenticator data, client data and signature taken. Real
/// ones are 37 bytes, a few hundred bytes, and at most 72 bytes.
const MAX_AUTHENTICATOR_DATA: usize = 1024;
const MAX_CLIENT_DATA: usize = 4096;
const MAX_SIGNATURE: usize = 128;

/// An uncompressed P-256 point: `0x04`, then X and Y, 32 bytes each.
const POINT_LEN: usize = 65;

/// Why an approval was not accepted. Logged on the runner; the daemon is
/// told only `approval_unverified`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unverified {
    /// The claim's answer carried no approval.
    NoApproval,
    /// This runner's configuration lists no approver device.
    NoApprovers,
    /// A field is not base64url, is too large, or the daemon's nonce is not
    /// 64 lowercase hex characters; or this runner's own scope is unusable.
    Malformed,
    /// The credential id is not one this runner lists.
    UnlistedDevice,
    /// The signature does not verify against the listed device's key.
    BadSignature,
    /// The authenticator data is for another relying party.
    WrongRelyingParty,
    /// The user-present flag is not set.
    UserNotPresent,
    /// A backup flag is set and synced credentials are not allowed.
    SyncedCredential,
    /// The client data is not a `webauthn.get` assertion.
    WrongType,
    /// The client data's origin is not listed, or it is cross-origin.
    WrongOrigin,
    /// The signed challenge is not the one for this runner's scope and
    /// runner nonce: an approval of something else, or of another job.
    WrongChallenge,
    /// The runner nonce is not the one recorded for this job, or was
    /// already spent.
    NonceSpent,
    /// The claim's answer came later after the submit than the runner's
    /// own limit allows, by its monotonic clock or its wall clock, or the
    /// wall clock went backwards in between.
    TooOld,
}

impl fmt::Display for Unverified {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Unverified::NoApproval => "the daemon sent no approval with the claim",
            Unverified::NoApprovers => {
                "no approver device is listed in this runner's configuration"
            }
            Unverified::Malformed => "the approval is malformed",
            Unverified::UnlistedDevice => "the approval is from a device this runner does not list",
            Unverified::BadSignature => {
                "the signature does not verify against the listed device key"
            }
            Unverified::WrongRelyingParty => "the approval is for another relying party",
            Unverified::UserNotPresent => "the approval does not say the user was present",
            Unverified::SyncedCredential => "the approval is from a credential that may be synced",
            Unverified::WrongType => "the signed client data is not an assertion",
            Unverified::WrongOrigin => {
                "the approval was made at an origin this runner does not list"
            }
            Unverified::WrongChallenge => "the approval is for another scope or another job",
            Unverified::TooOld => {
                "the approval arrived later after the submit than max_age_minutes allows, or \
                 the clock went backwards since the submit"
            }
            Unverified::NonceSpent => {
                "the runner nonce is not the one recorded for this job, or was already used"
            }
        })
    }
}

/// One listed device.
#[derive(Clone)]
struct Device {
    handle: String,
    credential_id: Vec<u8>,
    /// The uncompressed P-256 point.
    point: Vec<u8>,
}

/// The devices whose approval this runner accepts, and what an approval
/// must say. Built from the `[approval]` and `[approvers.<handle>]` tables.
#[derive(Clone)]
pub struct Approvers {
    rp_id_hash: [u8; 32],
    origins: Vec<String>,
    allow_synced: bool,
    /// How long after its submit a scope's approval is still acted on.
    max_age: Duration,
    /// How many approved recipes the runner runs at once.
    max_running: usize,
    devices: Vec<Device>,
}

/// How many recipes run at once when the configuration does not say.
const DEFAULT_MAX_RUNNING: usize = 4;

impl fmt::Debug for Approvers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Approvers")
            .field("origins", &self.origins)
            .field(
                "devices",
                &self.devices.iter().map(|d| &d.handle).collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

/// The fields of the client data JSON this check reads. A browser may add
/// others; a field given twice is an error.
#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    ty: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin", default)]
    cross_origin: Option<bool>,
}

fn decode(text: &str, max: usize) -> Result<Vec<u8>, Unverified> {
    // Four characters carry three bytes; refuse before decoding.
    if text.len() > max.div_ceil(3) * 4 {
        return Err(Unverified::Malformed);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| Unverified::Malformed)?;
    if bytes.is_empty() || bytes.len() > max {
        return Err(Unverified::Malformed);
    }
    Ok(bytes)
}

/// True when `point` is a point on the P-256 curve, so a mistyped key is
/// refused when the configuration loads and not at the first approval.
/// `ring` has no call that only parses a public key; a key agreement with
/// a throwaway private key performs the same check and its result is
/// dropped.
fn on_curve(point: &[u8]) -> bool {
    use ring::agreement::{ECDH_P256, EphemeralPrivateKey, UnparsedPublicKey, agree_ephemeral};
    let Ok(ours) = EphemeralPrivateKey::generate(&ECDH_P256, &ring::rand::SystemRandom::new())
    else {
        return false;
    };
    agree_ephemeral(ours, &UnparsedPublicKey::new(&ECDH_P256, point), |_| ()).is_ok()
}

/// True for exactly 64 lowercase hex characters, the daemon's nonce.
fn is_nonce(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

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

impl Approvers {
    /// Checks the two tables. With no `[approvers]` table the result lists
    /// no device and accepts nothing; `[approval]` is then optional.
    pub fn from_config(
        approval: Option<&ApprovalConfig>,
        approvers: &BTreeMap<String, ApproverConfig>,
    ) -> Result<Approvers, String> {
        let Some(approval) = approval else {
            if approvers.is_empty() {
                return Ok(Approvers {
                    rp_id_hash: [0; 32],
                    origins: Vec::new(),
                    allow_synced: false,
                    max_age: Duration::from_secs(15 * 60),
                    max_running: DEFAULT_MAX_RUNNING,
                    devices: Vec::new(),
                });
            }
            return Err(
                "[approvers] needs an [approval] table with rp_id and origins, \
                 copied from the daemon's rp_id and rp_origin"
                    .to_string(),
            );
        };
        if approval.rp_id.is_empty() {
            return Err("approval: rp_id must not be empty".to_string());
        }
        if approval.origins.is_empty() {
            return Err("approval: origins must list at least one origin".to_string());
        }
        if approval.max_age_minutes == 0 {
            return Err("approval: max_age_minutes must be at least 1".to_string());
        }
        if approval.max_running_recipes == 0 {
            return Err("approval: max_running_recipes must be at least 1".to_string());
        }
        for origin in &approval.origins {
            let ok = (origin.starts_with("https://") || origin.starts_with("http://"))
                && !origin.ends_with('/')
                && origin.bytes().all(|b| b.is_ascii_graphic());
            if !ok {
                return Err(format!(
                    "approval: origin {origin:?} must be a scheme and host as the approver's \
                     browser reports it, such as \"https://approve.example.internal\", with no \
                     trailing slash"
                ));
            }
        }
        let mut devices: Vec<Device> = Vec::new();
        for (handle, a) in approvers {
            let credential_id = URL_SAFE_NO_PAD
                .decode(&a.credential_id)
                .ok()
                .filter(|id| !id.is_empty() && id.len() <= MAX_CREDENTIAL_ID)
                .ok_or_else(|| {
                    format!("approver {handle}: credential_id is not unpadded URL-safe base64")
                })?;
            let point = URL_SAFE_NO_PAD
                .decode(&a.public_key)
                .ok()
                .filter(|p| p.len() == POINT_LEN && p[0] == 0x04 && on_curve(p))
                .ok_or_else(|| {
                    format!(
                        "approver {handle}: public_key is not a point on the P-256 curve in \
                         uncompressed form (65 bytes, unpadded URL-safe base64), as \
                         `shoephoned devices --export-keys` prints it"
                    )
                })?;
            if let Some(other) = devices.iter().find(|d| d.credential_id == credential_id) {
                return Err(format!(
                    "approver {handle}: the same credential_id as approver {}",
                    other.handle
                ));
            }
            devices.push(Device {
                handle: handle.clone(),
                credential_id,
                point,
            });
        }
        Ok(Approvers {
            rp_id_hash: challenge_of(approval.rp_id.as_bytes()),
            origins: approval.origins.clone(),
            allow_synced: approval.allow_synced_credentials,
            max_age: Duration::from_secs(u64::from(approval.max_age_minutes) * 60),
            max_running: usize::try_from(approval.max_running_recipes).unwrap_or(usize::MAX),
            devices,
        })
    }

    /// How many approved recipes the runner runs at once: `[approval]
    /// max_running_recipes`, or 4 with no `[approval]` table.
    pub fn max_running(&self) -> usize {
        self.max_running
    }

    /// True when an approval is too old to act on. The caller measures how
    /// long ago it submitted the scope on two clocks of its own, and either
    /// one saying more than `max_age_minutes` is enough. `monotonic` cannot
    /// be set back, but on some systems it stands still while the machine
    /// is suspended or a virtual machine is paused; `wall` counts that time
    /// but can be stepped. `wall` is `None` when the wall clock now reads
    /// earlier than it did at the submit: the age cannot be known then, so
    /// the approval is too old.
    pub fn too_old(&self, monotonic: Duration, wall: Option<Duration>) -> bool {
        match wall {
            Some(wall) => monotonic > self.max_age || wall > self.max_age,
            None => true,
        }
    }

    /// True when no device is listed, so no recipe can ever be verified.
    pub fn is_empty(&self) -> bool {
        self.devices.is_empty()
    }

    /// Checks `approval` against `scope`, which must be this runner's own
    /// copy of what it submitted, runner nonce included. Returns the handle
    /// of the listed device that signed.
    pub fn verify(
        &self,
        scope: &RecipeScope,
        approval: Option<&ApprovalWire>,
    ) -> Result<&str, Unverified> {
        let approval = approval.ok_or(Unverified::NoApproval)?;
        if self.devices.is_empty() {
            return Err(Unverified::NoApprovers);
        }
        if !is_nonce(&approval.nonce) {
            return Err(Unverified::Malformed);
        }
        let credential_id = decode(&approval.credential_id, MAX_CREDENTIAL_ID)?;
        let auth_data = decode(&approval.authenticator_data, MAX_AUTHENTICATOR_DATA)?;
        let client_data = decode(&approval.client_data_json, MAX_CLIENT_DATA)?;
        let signature = decode(&approval.signature, MAX_SIGNATURE)?;

        let device = self
            .devices
            .iter()
            .find(|d| d.credential_id == credential_id)
            .ok_or(Unverified::UnlistedDevice)?;

        let mut signed = auth_data.clone();
        signed.extend_from_slice(&challenge_of(&client_data));
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &device.point)
            .verify(&signed, &signature)
            .map_err(|_| Unverified::BadSignature)?;

        // Relying-party hash (32), flags (1), counter (4).
        if auth_data.len() < 37 {
            return Err(Unverified::Malformed);
        }
        if auth_data[..32] != self.rp_id_hash {
            return Err(Unverified::WrongRelyingParty);
        }
        let flags = auth_data[32];
        if flags & FLAG_USER_PRESENT == 0 {
            return Err(Unverified::UserNotPresent);
        }
        if !self.allow_synced && flags & (FLAG_BACKUP_ELIGIBLE | FLAG_BACKUP_STATE) != 0 {
            return Err(Unverified::SyncedCredential);
        }

        let client: ClientData =
            serde_json::from_slice(&client_data).map_err(|_| Unverified::Malformed)?;
        if client.ty != "webauthn.get" {
            return Err(Unverified::WrongType);
        }
        if client.cross_origin == Some(true) || !self.origins.contains(&client.origin) {
            return Err(Unverified::WrongOrigin);
        }
        let bytes = scope
            .bytes_to_sign(&approval.nonce)
            .ok_or(Unverified::Malformed)?;
        if client.challenge != URL_SAFE_NO_PAD.encode(challenge_of(&bytes)) {
            return Err(Unverified::WrongChallenge);
        }
        Ok(&device.handle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

    const RP_ID: &str = "approve.example.internal";
    const ORIGIN: &str = "https://approve.example.internal";
    const NONCE: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    /// A device: a fresh ES256 key and a credential id.
    struct Key {
        pair: EcdsaKeyPair,
        id: Vec<u8>,
    }

    impl Key {
        fn new(id: &[u8]) -> Key {
            let rng = SystemRandom::new();
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
            let pair =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
                    .unwrap();
            Key {
                pair,
                id: id.to_vec(),
            }
        }

        fn listed(&self) -> ApproverConfig {
            let point = self.pair.public_key().as_ref();
            ApproverConfig {
                credential_id: URL_SAFE_NO_PAD.encode(&self.id),
                public_key: public_key_text(&point[1..33], &point[33..65]).unwrap(),
            }
        }
    }

    /// What goes into one assertion; each test changes one thing.
    struct Made {
        rp_id: String,
        flags: u8,
        ty: String,
        origin: String,
        cross_origin: bool,
        scope: RecipeScope,
        nonce: String,
        /// Sign these bytes' challenge and not the scope's.
        other_bytes: Option<Vec<u8>>,
    }

    fn scope() -> RecipeScope {
        RecipeScope {
            recipe: "dns-record-delete".into(),
            definition: "a".repeat(64),
            args: "b".repeat(64),
            tree: None,
            runner_nonce: "c".repeat(64),
        }
    }

    fn made() -> Made {
        Made {
            rp_id: RP_ID.into(),
            flags: 0x05,
            ty: "webauthn.get".into(),
            origin: ORIGIN.into(),
            cross_origin: false,
            scope: scope(),
            nonce: NONCE.into(),
            other_bytes: None,
        }
    }

    fn assertion(key: &Key, m: &Made) -> ApprovalWire {
        let bytes = m
            .other_bytes
            .clone()
            .unwrap_or_else(|| m.scope.bytes_to_sign(&m.nonce).unwrap());
        let challenge = URL_SAFE_NO_PAD.encode(challenge_of(&bytes));
        let client_data = serde_json::json!({
            "type": m.ty,
            "challenge": challenge,
            "origin": m.origin,
            "crossOrigin": m.cross_origin,
        })
        .to_string()
        .into_bytes();
        let mut auth_data = challenge_of(m.rp_id.as_bytes()).to_vec();
        auth_data.push(m.flags);
        auth_data.extend_from_slice(&7u32.to_be_bytes());
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&challenge_of(&client_data));
        let signature = key.pair.sign(&SystemRandom::new(), &signed).unwrap();
        ApprovalWire {
            nonce: m.nonce.clone(),
            credential_id: URL_SAFE_NO_PAD.encode(&key.id),
            authenticator_data: URL_SAFE_NO_PAD.encode(&auth_data),
            client_data_json: URL_SAFE_NO_PAD.encode(&client_data),
            signature: URL_SAFE_NO_PAD.encode(signature.as_ref()),
        }
    }

    fn approval_config() -> ApprovalConfig {
        ApprovalConfig {
            rp_id: RP_ID.into(),
            origins: vec![ORIGIN.into()],
            allow_synced_credentials: false,
            max_age_minutes: 15,
            max_running_recipes: 4,
        }
    }

    #[test]
    fn the_running_limit_is_the_runners_own_setting() {
        let none = Approvers::from_config(None, &BTreeMap::new()).unwrap();
        assert_eq!(none.max_running(), 4, "with no [approval] table");
        let phone = Key::new(b"phone-credential");
        let table: BTreeMap<String, ApproverConfig> =
            [("phone".to_string(), phone.listed())].into();
        let mut config = approval_config();
        assert_eq!(
            Approvers::from_config(Some(&config), &table)
                .unwrap()
                .max_running(),
            4
        );
        config.max_running_recipes = 1;
        assert_eq!(
            Approvers::from_config(Some(&config), &table)
                .unwrap()
                .max_running(),
            1
        );
        // No limit is not a setting.
        config.max_running_recipes = 0;
        let refused = Approvers::from_config(Some(&config), &table).unwrap_err();
        assert!(refused.contains("max_running_recipes"), "{refused}");
    }

    #[test]
    fn an_approval_is_too_old_past_the_limit_and_not_at_it() {
        let phone = Key::new(b"phone-credential");
        let table: BTreeMap<String, ApproverConfig> =
            [("phone".to_string(), phone.listed())].into();
        let mut config = approval_config();
        config.max_age_minutes = 2;
        let a = Approvers::from_config(Some(&config), &table).unwrap();
        let (limit, zero) = (Duration::from_secs(120), Duration::ZERO);
        let past = limit + Duration::from_nanos(1);
        assert!(!a.too_old(zero, Some(zero)));
        assert!(!a.too_old(limit, Some(limit)), "at the limit on both");
        // Either clock past the limit is enough.
        assert!(a.too_old(past, Some(zero)));
        assert!(a.too_old(Duration::from_secs(3600), Some(limit)));
        // The machine was suspended: the monotonic clock stood still and
        // the wall clock did not.
        assert!(a.too_old(zero, Some(past)));
        assert!(a.too_old(limit, Some(Duration::from_secs(3600))));
        // The wall clock went backwards: the age cannot be known.
        assert!(a.too_old(zero, None));
        // The default, and the limit with no [approval] table at all.
        let default = Approvers::from_config(Some(&approval_config()), &table).unwrap();
        let quarter = Duration::from_secs(15 * 60);
        assert!(!default.too_old(quarter, Some(quarter)));
        assert!(default.too_old(quarter + Duration::from_secs(1), Some(zero)));
        assert!(default.too_old(zero, Some(quarter + Duration::from_secs(1))));
        let none = Approvers::from_config(None, &BTreeMap::new()).unwrap();
        assert!(none.too_old(quarter + Duration::from_secs(1), Some(zero)));
        // No limit is not a setting.
        config.max_age_minutes = 0;
        assert!(Approvers::from_config(Some(&config), &table).is_err());
    }

    fn approvers(keys: &[(&str, &Key)]) -> Approvers {
        let table = keys
            .iter()
            .map(|(handle, key)| (handle.to_string(), key.listed()))
            .collect();
        Approvers::from_config(Some(&approval_config()), &table).unwrap()
    }

    #[test]
    fn a_listed_devices_approval_of_this_scope_is_accepted() {
        let (phone, spare) = (Key::new(b"phone-credential"), Key::new(b"spare-credential"));
        let a = approvers(&[("phone", &phone), ("spare", &spare)]);
        assert_eq!(
            a.verify(&scope(), Some(&assertion(&phone, &made()))),
            Ok("phone")
        );
        assert_eq!(
            a.verify(&scope(), Some(&assertion(&spare, &made()))),
            Ok("spare")
        );
        // User presence alone is enough, as it is for the daemon.
        let mut m = made();
        m.flags = 0x01;
        assert_eq!(
            a.verify(&scope(), Some(&assertion(&phone, &m))),
            Ok("phone")
        );
    }

    #[test]
    fn no_approval_is_refused() {
        let phone = Key::new(b"phone-credential");
        let a = approvers(&[("phone", &phone)]);
        assert_eq!(a.verify(&scope(), None), Err(Unverified::NoApproval));
    }

    #[test]
    fn with_no_listed_device_nothing_is_accepted() {
        let phone = Key::new(b"phone-credential");
        let good = assertion(&phone, &made());
        let none = Approvers::from_config(None, &BTreeMap::new()).unwrap();
        assert!(none.is_empty());
        assert_eq!(
            none.verify(&scope(), Some(&good)),
            Err(Unverified::NoApprovers)
        );
        let table_only =
            Approvers::from_config(Some(&approval_config()), &BTreeMap::new()).unwrap();
        assert_eq!(
            table_only.verify(&scope(), Some(&good)),
            Err(Unverified::NoApprovers)
        );
    }

    #[test]
    fn a_signature_by_an_unlisted_key_is_refused() {
        let (phone, stranger) = (Key::new(b"phone-credential"), Key::new(b"other-credential"));
        let a = approvers(&[("phone", &phone)]);
        // Under its own credential id, which is not listed.
        assert_eq!(
            a.verify(&scope(), Some(&assertion(&stranger, &made()))),
            Err(Unverified::UnlistedDevice)
        );
        // Under the listed device's credential id.
        let mut forged = assertion(&stranger, &made());
        forged.credential_id = URL_SAFE_NO_PAD.encode(&phone.id);
        assert_eq!(
            a.verify(&scope(), Some(&forged)),
            Err(Unverified::BadSignature)
        );
    }

    #[test]
    fn an_approval_of_a_different_scope_is_refused() {
        let phone = Key::new(b"phone-credential");
        let a = approvers(&[("phone", &phone)]);
        let change: [fn(&mut RecipeScope); 5] = [
            |s| s.recipe = "backup-prune".into(),
            |s| s.definition = "d".repeat(64),
            |s| s.args = "e".repeat(64),
            |s| s.tree = Some("f".repeat(64)),
            |s| s.runner_nonce = "0".repeat(64),
        ];
        for (i, f) in change.iter().enumerate() {
            let mut m = made();
            f(&mut m.scope);
            assert_eq!(
                a.verify(&scope(), Some(&assertion(&phone, &m))),
                Err(Unverified::WrongChallenge),
                "change {i}"
            );
        }
    }

    #[test]
    fn an_approval_of_another_kind_of_request_is_refused() {
        // The listed device approved something real, for this relying party
        // and at this origin, and it was not a recipe: an attest statement,
        // an apply, or bytes that only start like a recipe scope.
        let phone = Key::new(b"phone-credential");
        let a = approvers(&[("phone", &phone)]);
        let recipe_bytes = String::from_utf8(scope().bytes_to_sign(NONCE).unwrap()).unwrap();
        for other in [
            format!(
                "shoephone-attest-v1\nservice=board\naction=run\nservice_nonce=x\nnonce={NONCE}\n"
            ),
            recipe_bytes.replace("shoephone-recipe-v1", "shoephone-apply-v1"),
            recipe_bytes.replace("shoephone-recipe-v1", "shoephone-recipe-v2"),
            format!("{recipe_bytes}extra=1\n"),
            recipe_bytes.trim_end().to_string(),
        ] {
            let mut m = made();
            m.other_bytes = Some(other.clone().into_bytes());
            assert_eq!(
                a.verify(&scope(), Some(&assertion(&phone, &m))),
                Err(Unverified::WrongChallenge),
                "{other:?}"
            );
        }
        // The same helper with the recipe's own bytes is accepted, so the
        // refusals above are about the bytes.
        let mut m = made();
        m.other_bytes = Some(recipe_bytes.into_bytes());
        assert_eq!(
            a.verify(&scope(), Some(&assertion(&phone, &m))),
            Ok("phone")
        );
    }

    #[test]
    fn an_approval_replayed_under_another_nonce_is_refused() {
        let phone = Key::new(b"phone-credential");
        let a = approvers(&[("phone", &phone)]);
        // Signed with one daemon nonce, handed over with another.
        let mut replayed = assertion(&phone, &made());
        replayed.nonce = "f".repeat(64);
        assert_eq!(
            a.verify(&scope(), Some(&replayed)),
            Err(Unverified::WrongChallenge)
        );
        // The same approval against a later job's scope: only the runner
        // nonce differs, and that is enough.
        let mut later = scope();
        later.runner_nonce = "9".repeat(64);
        assert_eq!(
            a.verify(&later, Some(&assertion(&phone, &made()))),
            Err(Unverified::WrongChallenge)
        );
    }

    #[test]
    fn a_different_relying_party_is_refused() {
        let phone = Key::new(b"phone-credential");
        let a = approvers(&[("phone", &phone)]);
        let mut m = made();
        m.rp_id = "elsewhere.example.internal".into();
        assert_eq!(
            a.verify(&scope(), Some(&assertion(&phone, &m))),
            Err(Unverified::WrongRelyingParty)
        );
    }

    #[test]
    fn an_origin_that_is_not_listed_is_refused() {
        let phone = Key::new(b"phone-credential");
        let a = approvers(&[("phone", &phone)]);
        for origin in [
            "https://elsewhere.example.internal",
            "http://approve.example.internal",
            "https://approve.example.internal/",
            "https://approve.example.internal.evil.example",
        ] {
            let mut m = made();
            m.origin = origin.into();
            assert_eq!(
                a.verify(&scope(), Some(&assertion(&phone, &m))),
                Err(Unverified::WrongOrigin),
                "{origin}"
            );
        }
        let mut m = made();
        m.cross_origin = true;
        assert_eq!(
            a.verify(&scope(), Some(&assertion(&phone, &m))),
            Err(Unverified::WrongOrigin)
        );
    }

    #[test]
    fn user_presence_not_set_is_refused() {
        let phone = Key::new(b"phone-credential");
        let a = approvers(&[("phone", &phone)]);
        for flags in [0x00, 0x04] {
            let mut m = made();
            m.flags = flags;
            assert_eq!(
                a.verify(&scope(), Some(&assertion(&phone, &m))),
                Err(Unverified::UserNotPresent),
                "flags {flags:#x}"
            );
        }
    }

    #[test]
    fn a_synced_credential_is_refused_unless_the_configuration_allows_it() {
        let phone = Key::new(b"phone-credential");
        let a = approvers(&[("phone", &phone)]);
        let table: BTreeMap<String, ApproverConfig> =
            [("phone".to_string(), phone.listed())].into();
        let mut allowing = approval_config();
        allowing.allow_synced_credentials = true;
        let allowing = Approvers::from_config(Some(&allowing), &table).unwrap();
        for flags in [0x0d, 0x1d, 0x15] {
            let mut m = made();
            m.flags = flags;
            let signed = assertion(&phone, &m);
            assert_eq!(
                a.verify(&scope(), Some(&signed)),
                Err(Unverified::SyncedCredential),
                "flags {flags:#x}"
            );
            assert_eq!(allowing.verify(&scope(), Some(&signed)), Ok("phone"));
        }
    }

    #[test]
    fn a_registration_is_not_an_assertion() {
        let phone = Key::new(b"phone-credential");
        let a = approvers(&[("phone", &phone)]);
        let mut m = made();
        m.ty = "webauthn.create".into();
        assert_eq!(
            a.verify(&scope(), Some(&assertion(&phone, &m))),
            Err(Unverified::WrongType)
        );
    }

    #[test]
    fn any_byte_changed_after_signing_is_refused() {
        let phone = Key::new(b"phone-credential");
        let a = approvers(&[("phone", &phone)]);
        let good = assertion(&phone, &made());
        let flip = |text: &str, at: usize| {
            let mut bytes = URL_SAFE_NO_PAD.decode(text).unwrap();
            bytes[at] ^= 0x01;
            URL_SAFE_NO_PAD.encode(bytes)
        };
        // The user-present flag set after the fact on a signed "not present".
        let mut m = made();
        m.flags = 0x00;
        let mut raised = assertion(&phone, &m);
        raised.authenticator_data = flip(&raised.authenticator_data, 32);
        assert_eq!(
            a.verify(&scope(), Some(&raised)),
            Err(Unverified::BadSignature)
        );
        let mut changed = good.clone();
        changed.client_data_json = flip(&changed.client_data_json, 20);
        assert_eq!(
            a.verify(&scope(), Some(&changed)),
            Err(Unverified::BadSignature)
        );
        let mut changed = good.clone();
        changed.authenticator_data = flip(&changed.authenticator_data, 0);
        assert_eq!(
            a.verify(&scope(), Some(&changed)),
            Err(Unverified::BadSignature)
        );
    }

    #[test]
    fn malformed_fields_are_refused_before_anything_is_verified() {
        let phone = Key::new(b"phone-credential");
        let a = approvers(&[("phone", &phone)]);
        let good = assertion(&phone, &made());
        let edits: [fn(&mut ApprovalWire); 9] = [
            |x| x.nonce = "n1".into(),
            |x| x.nonce = "A".repeat(64),
            |x| x.nonce = format!("{}\nrecipe=other", "a".repeat(51)),
            |x| x.credential_id = "not base64!".into(),
            |x| x.credential_id = String::new(),
            |x| x.authenticator_data.push('='),
            |x| x.client_data_json = "A".repeat(8192),
            |x| x.signature = "A".repeat(400),
            |x| x.signature = String::new(),
        ];
        for (i, f) in edits.iter().enumerate() {
            let mut x = good.clone();
            f(&mut x);
            assert_eq!(
                a.verify(&scope(), Some(&x)),
                Err(Unverified::Malformed),
                "edit {i}"
            );
        }
    }

    #[test]
    fn signed_client_data_that_is_not_the_expected_json_is_refused() {
        let phone = Key::new(b"phone-credential");
        let a = approvers(&[("phone", &phone)]);
        let challenge =
            URL_SAFE_NO_PAD.encode(challenge_of(&scope().bytes_to_sign(NONCE).unwrap()));
        let sign = |client_data: &str, auth_len: usize| {
            let mut auth_data = challenge_of(RP_ID.as_bytes()).to_vec();
            auth_data.push(0x05);
            auth_data.extend_from_slice(&7u32.to_be_bytes());
            auth_data.truncate(auth_len);
            let mut signed = auth_data.clone();
            signed.extend_from_slice(&challenge_of(client_data.as_bytes()));
            let signature = phone.pair.sign(&SystemRandom::new(), &signed).unwrap();
            ApprovalWire {
                nonce: NONCE.into(),
                credential_id: URL_SAFE_NO_PAD.encode(&phone.id),
                authenticator_data: URL_SAFE_NO_PAD.encode(&auth_data),
                client_data_json: URL_SAFE_NO_PAD.encode(client_data),
                signature: URL_SAFE_NO_PAD.encode(signature.as_ref()),
            }
        };
        let whole = format!(
            r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"{ORIGIN}","extra":1}}"#
        );
        assert_eq!(a.verify(&scope(), Some(&sign(&whole, 37))), Ok("phone"));
        // Authenticator data too short to hold flags and a counter.
        assert_eq!(
            a.verify(&scope(), Some(&sign(&whole, 33))),
            Err(Unverified::Malformed)
        );
        // A challenge given twice: the second must not win.
        let twice = format!(
            r#"{{"type":"webauthn.get","challenge":"AAAA","challenge":"{challenge}","origin":"{ORIGIN}"}}"#
        );
        assert_eq!(
            a.verify(&scope(), Some(&sign(&twice, 37))),
            Err(Unverified::Malformed)
        );
        // The challenge with padding is not the encoding a device sends.
        let padded =
            format!(r#"{{"type":"webauthn.get","challenge":"{challenge}=","origin":"{ORIGIN}"}}"#);
        assert_eq!(
            a.verify(&scope(), Some(&sign(&padded, 37))),
            Err(Unverified::WrongChallenge)
        );
        assert_eq!(
            a.verify(&scope(), Some(&sign("not json", 37))),
            Err(Unverified::Malformed)
        );
    }

    #[test]
    fn the_tables_are_checked_at_load() {
        let phone = Key::new(b"phone-credential");
        let one: BTreeMap<String, ApproverConfig> = [("phone".to_string(), phone.listed())].into();
        // Approvers with no [approval] table.
        assert!(Approvers::from_config(None, &one).is_err());
        let bad_approval: [fn(&mut ApprovalConfig); 5] = [
            |a| a.rp_id = String::new(),
            |a| a.origins = Vec::new(),
            |a| a.origins = vec!["approve.example.internal".into()],
            |a| a.origins = vec!["https://approve.example.internal/".into()],
            |a| a.origins = vec!["https://approve.example.internal ".into()],
        ];
        for (i, f) in bad_approval.iter().enumerate() {
            let mut a = approval_config();
            f(&mut a);
            assert!(Approvers::from_config(Some(&a), &one).is_err(), "edit {i}");
        }
        let bad_key: [fn(&mut ApproverConfig); 7] = [
            |k| k.credential_id = String::new(),
            |k| k.credential_id = "not base64!".into(),
            |k| k.public_key = "AAAA".into(),
            |k| k.public_key.push('A'),
            // A compressed-point prefix where 0x04 belongs.
            |k| k.public_key.replace_range(0..2, "Ag"),
            // The right shape, and not a point on the curve: all zeros, and
            // a real key with one character mistyped.
            |k| k.public_key = format!("B{}", "A".repeat(86)),
            |k| {
                let c = if k.public_key.as_bytes()[40] == b'A' {
                    "B"
                } else {
                    "A"
                };
                k.public_key.replace_range(40..41, c);
            },
        ];
        for (i, f) in bad_key.iter().enumerate() {
            let mut k = phone.listed();
            f(&mut k);
            let table = [("phone".to_string(), k)].into();
            assert!(
                Approvers::from_config(Some(&approval_config()), &table).is_err(),
                "edit {i}"
            );
        }
        // One credential listed under two handles.
        let two = [
            ("phone".to_string(), phone.listed()),
            ("again".to_string(), phone.listed()),
        ]
        .into();
        assert!(Approvers::from_config(Some(&approval_config()), &two).is_err());
    }

    #[test]
    fn the_public_key_text_is_the_uncompressed_point() {
        let text = public_key_text(&[1; 32], &[2; 32]).unwrap();
        let point = URL_SAFE_NO_PAD.decode(text).unwrap();
        assert_eq!(point.len(), 65);
        assert_eq!(point[0], 0x04);
        assert_eq!(&point[1..33], &[1; 32]);
        assert_eq!(&point[33..], &[2; 32]);
        assert_eq!(public_key_text(&[1; 31], &[2; 32]), None);
    }
}
