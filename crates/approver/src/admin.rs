// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! What the console verbs do to the stored state, and what they answer, so
//! that a remote administrator does the same through the same code. There is
//! no route here: who may call these is the program's business.

use serde::{Deserialize, Serialize};

/// For a program that administers over the network to read addresses with.
pub use webauthn_rs::prelude::Url;

use crate::ca::OsEntropy;
use crate::grant::Entropy;
use crate::host::SystemTime;
use crate::storage::Storage;
use crate::store::{self, Device, EnrollCode, LedgerEntry, TrustRecord};

#[derive(Debug, Serialize, Deserialize)]
pub struct EnrollRequest {
    pub name: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct DevicesRequest {
    #[serde(default)]
    pub export_keys: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ForgetRequest {
    /// A device's name, or the start of its handle.
    pub target: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct UntrustRequest {
    pub project: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum Enrollment {
    Opened {
        /// As it is read out and typed in.
        code: String,
        rp_origin: String,
        minutes: u64,
    },
    /// A device of that name is enrolled already.
    Taken { handle: String },
}

/// What a device can be sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PushState {
    Ok,
    NoSecret,
    NoToken,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DeviceLine {
    pub handle: String,
    pub name: String,
    pub enrolled_at: u64,
    pub push: PushState,
}

/// The public keys in a runner's form, and the handles left out of it.
#[derive(Debug, Serialize, Deserialize)]
pub struct Exported {
    pub tables: String,
    pub skipped: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Devices {
    pub devices: Vec<DeviceLine>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exported: Option<Exported>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum Forgotten {
    Removed {
        name: String,
        remaining: usize,
    },
    /// More than one device answers to it, so none is removed.
    Ambiguous {
        matches: Vec<DeviceLine>,
    },
    NoMatch {
        devices: Vec<DeviceLine>,
    },
    Vanished,
}

impl Forgotten {
    pub fn changed(&self) -> bool {
        matches!(self, Forgotten::Removed { .. })
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Untrusted {
    pub record: Option<TrustRecord>,
}

fn line(device: &Device) -> DeviceLine {
    DeviceLine {
        handle: device.handle(),
        name: device.name.clone(),
        enrolled_at: device.enrolled_at,
        push: match (&device.push_token, &device.push_secret_sha256) {
            (Some(_), Some(_)) => PushState::Ok,
            (Some(_), None) => PushState::NoSecret,
            (None, _) => PushState::NoToken,
        },
    }
}

/// Open an enrollment for a device to be called `name`. A name already taken
/// is refused here to save the person the trip; `enroll_finish` is the check
/// that counts.
pub fn enroll(
    storage: &dyn Storage,
    name: &str,
    sign_in: bool,
    rp_origin: &str,
    now: SystemTime,
) -> Result<Enrollment, String> {
    let devices = storage.load_devices()?;
    if let Some(taken) = devices.iter().find(|d| d.name == name) {
        return Ok(Enrollment::Taken {
            handle: taken.handle(),
        });
    }
    let raw = enroll_code(sign_in);
    storage.save_enroll_code(&EnrollCode {
        sha256: store::sha256_hex(&raw),
        device_name: name.to_owned(),
        expires_at: store::unix(now) + EnrollCode::TTL_SECS,
        failures: 0,
    })?;
    Ok(Enrollment::Opened {
        code: grouped(&raw),
        rp_origin: rp_origin.to_owned(),
        minutes: EnrollCode::TTL_SECS / 60,
    })
}

pub fn devices(storage: &dyn Storage, export_keys: bool) -> Result<Devices, String> {
    let devices = storage.load_devices()?;
    let exported = export_keys.then(|| {
        let (tables, skipped) = store::export_approver_keys(&devices);
        Exported { tables, skipped }
    });
    Ok(Devices {
        devices: devices.iter().map(line).collect(),
        exported,
    })
}

/// Remove the one device `target` names. Names are not unique, and the common
/// case of two is a replacement enrolled under the name it replaces, so more
/// than one match removes nothing.
pub fn forget(storage: &dyn Storage, target: &str, now: SystemTime) -> Result<Forgotten, String> {
    let devices = storage.load_devices()?;
    let matches: Vec<&Device> = devices
        .iter()
        .filter(|d| d.name == target || d.handle().starts_with(target))
        .collect();
    let found = match matches[..] {
        [] => {
            return Ok(Forgotten::NoMatch {
                devices: devices.iter().map(line).collect(),
            });
        }
        [one] => one,
        _ => {
            return Ok(Forgotten::Ambiguous {
                matches: matches.iter().map(|d| line(d)).collect(),
            });
        }
    };
    Ok(match store::forget_device(storage, &found.handle(), now)? {
        Some(remaining) => Forgotten::Removed {
            name: found.name.clone(),
            remaining,
        },
        None => Forgotten::Vanished,
    })
}

/// Drop a project's trust record and write one `untrusted` ledger line
/// (`host` is the project, `id` the removed record's job). Nothing pushes it:
/// the phone learns of it from the ledger view. If the line cannot be written
/// the record is already gone, unless the caller's transaction undoes both,
/// and the error says so.
pub fn untrust(storage: &dyn Storage, project: &str, now: SystemTime) -> Result<Untrusted, String> {
    let mut record = None;
    storage.update_trusted(&mut |records| {
        record = records.iter().find(|r| r.project == project).cloned();
        records.retain(|r| r.project != project);
        Ok(())
    })?;
    if let Some(record) = &record {
        let entry = LedgerEntry {
            seq: None,
            at: store::unix(now),
            kind: "untrusted".to_owned(),
            host: record.project.clone(),
            id: Some(record.job),
            serial: None,
            until: None,
            reason: None,
            context: None,
            category: None,
            caller: None,
        };
        storage.append_ledger(&[entry]).map_err(|e| {
            format!("the trust record was removed but the ledger line could not be written: {e}")
        })?;
    }
    Ok(Untrusted { record })
}

/// What a code is made of: no letter or digit that reads as another.
const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// The length of a code with sign-in on.
const LONG_CODE: usize = 26;

/// Whether `code` is one [`enroll`] could have answered with sign-in on.
pub fn is_long_code(code: &str) -> bool {
    let plain = code.replace('-', "");
    plain.len() == LONG_CODE
        && plain.bytes().all(|b| ALPHABET.contains(&b))
        && grouped(&plain) == code
}

/// A new enrollment code. With sign-in on it is 130 random bits, too long to
/// guess, so that wrong guesses need not be counted and a stranger's cannot
/// cancel it; without, it is the 40 bits that five guesses are allowed at.
/// The daemon takes either case.
fn enroll_code(sign_in: bool) -> String {
    let mut buf = vec![0u8; if sign_in { LONG_CODE } else { 8 }];
    OsEntropy.fill(&mut buf);
    buf.iter()
        .map(|b| ALPHABET[(b & 31) as usize] as char)
        .collect()
}

/// `code` in groups of four, as it is read out and typed in.
fn grouped(code: &str) -> String {
    code.as_bytes()
        .chunks(4)
        .map(String::from_utf8_lossy)
        .collect::<Vec<_>>()
        .join("-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_is_long_only_with_sign_in_on() {
        assert_eq!(enroll_code(false).len(), 8);
        let long = enroll_code(true);
        assert_eq!(long.len(), 26);
        assert!(
            long.bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        );
        assert_eq!(grouped("ABCDEFGH"), "ABCD-EFGH");
        assert_eq!(grouped(&long).len(), 32);
    }
}
