// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The forms of the enrolled devices, the console-minted enrollment code,
//! the ledger and the trust records, and the rules about them; where they
//! are kept is [`crate::storage::Storage`]'s business.
//!
//! These are not all that survives a restart. The daemon also saves open
//! windows, pending requests, jobs, attest requests, recipe catalogs, the
//! gate's counters, the ceremonies in progress, the certificates it may hand
//! out again and recent runner nonces in its state (see [`crate::server`]),
//! and restores them as far as the ledger and the configuration back them,
//! so a restart is not a kill switch.

use crate::host::{SystemTime, UNIX_EPOCH};
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use webauthn_rs::prelude::SecurityKey;

use crate::grant::{Event, LedgerFacts};
use crate::job::JobEvent;
use crate::storage::Storage;

/// One enrolled approver device.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    pub name: String,
    pub enrolled_at: u64,
    pub key: SecurityKey,
    /// APNs device token, hex, registered by the app after enrollment.
    /// Absent for a device that has never registered (a hardware key).
    #[serde(default)]
    pub push_token: Option<String>,
    /// Which pushes this device asked for, by [`Push::kind`] name. Absent
    /// means all of them (a device registered before the choice existed).
    #[serde(default)]
    pub push_kinds: Option<Vec<String>>,
    /// SHA-256 of the per-device secret minted at enrollment, which
    /// `push/register` requires the caller to present. Absent for a device
    /// enrolled before that check existed; such a device is refused at
    /// `push/register` until it enrolls again.
    #[serde(default)]
    pub push_secret_sha256: Option<String>,
}

impl Device {
    /// A short stable handle, because names are not unique: `enroll` accepts
    /// any name, so enrolling a replacement under the name it replaces
    /// leaves two devices answering to it. Derived from the credential id,
    /// which is the only thing about a device that is guaranteed distinct.
    pub fn handle(&self) -> String {
        let cred = webauthn_rs::prelude::Credential::from(self.key.clone());
        cred.cred_id
            .iter()
            .take(4)
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}

impl Device {
    /// The device's public credential, if it is an ES256 key (P-256), which
    /// is what the app and hardware keys use: the credential id and the
    /// key's X and Y coordinates. Nothing else about the device.
    pub fn es256_key(&self) -> Option<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        use webauthn_rs::prelude::{COSEAlgorithm, COSEKeyType, Credential, ECDSACurve};
        let cred = Credential::from(self.key.clone());
        match (&cred.cred.type_, &cred.cred.key) {
            (COSEAlgorithm::ES256, COSEKeyType::EC_EC2(ec))
                if ec.curve == ECDSACurve::SECP256R1 =>
            {
                Some((cred.cred_id.clone(), ec.x.clone(), ec.y.clone()))
            }
            _ => None,
        }
    }
}

/// Read a device list in its stored form. Every [`Storage`] loads through
/// this, so that a stored attestation certificate never decides whether a
/// device loads: nothing reads it after enrollment, and a newer certificate
/// parser may refuse one that an older daemon stored.
///
/// A record that does not parse as it is gets one more try with its
/// attestation data replaced by "None", and `log` is told which device.
/// Every other field parses as strictly as ever, and a list with a record
/// that is still bad fails with the error it had at first. Nothing is
/// written here; the next save drops what was left out.
pub fn parse_devices(json: &[u8], log: &dyn Fn(&str)) -> Result<Vec<Device>, serde_json::Error> {
    serde_json::from_slice(json).or_else(|first| {
        let Ok(records) = serde_json::from_slice::<Vec<&RawValue>>(json) else {
            return Err(first);
        };
        let mut devices = Vec::new();
        let mut stripped = Vec::new();
        for record in records {
            if let Ok(device) = serde_json::from_str::<Device>(record.get()) {
                devices.push(device);
            } else if let Some(device) = without_attestation(record.get()) {
                stripped.push(device.name.clone());
                devices.push(device);
            } else {
                return Err(first);
            }
        }
        for name in stripped {
            log(&format!(
                "shoephoned: device {name:?} has stored attestation data that cannot be read; \
                 loading the device without it"
            ));
        }
        Ok(devices)
    })
}

/// The device in `record` with its attestation data replaced by "None", if it
/// parses that way. The text is spliced, not parsed and written out again,
/// which would quietly merge a field that appears twice.
fn without_attestation(record: &str) -> Option<Device> {
    #[derive(Deserialize)]
    struct Record<'a> {
        #[serde(borrow)]
        key: Key<'a>,
    }
    #[derive(Deserialize)]
    struct Key<'a> {
        #[serde(borrow)]
        cred: Cred<'a>,
    }
    #[derive(Deserialize)]
    struct Cred<'a> {
        #[serde(borrow)]
        attestation: Attestation<'a>,
    }
    #[derive(Deserialize)]
    struct Attestation<'a> {
        #[serde(borrow)]
        data: &'a RawValue,
    }
    let found: Record = serde_json::from_str(record).ok()?;
    let data = found.key.cred.attestation.data.get();
    // `data` is a slice of `record`, so this is where it starts.
    let at = data.as_ptr() as usize - record.as_ptr() as usize;
    let mut spliced = record.to_owned();
    spliced.replace_range(at..at + data.len(), "\"None\"");
    serde_json::from_str(&spliced).ok()
}

/// The enrolled devices' public keys as `[approvers.<handle>]` tables, the
/// form a runner's configuration takes, for `shoephoned devices
/// --export-keys`. Each table holds the credential id and the public key
/// and nothing else: no name, no push token, no counter. A comment above it
/// gives the key's fingerprint for convenience only: the one to compare with
/// the app is the one the runner's `check-config` prints. Also returns the
/// handles of the devices left out because their key is not ES256.
///
/// A table is named by the device's handle, which `shoephoned devices`
/// lists beside its name. Two devices whose handles collide get `-2`, `-3`
/// and so on appended, so the text always parses.
pub fn export_approver_keys(devices: &[Device]) -> (String, Vec<String>) {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let mut out = String::new();
    let mut skipped = Vec::new();
    let mut seen: std::collections::BTreeMap<String, u32> = Default::default();
    for device in devices {
        let handle = device.handle();
        let Some((id, x, y)) = device.es256_key() else {
            skipped.push(handle);
            continue;
        };
        let count = seen.get(&handle).copied().unwrap_or(0) + 1;
        let table = if count == 1 {
            handle.clone()
        } else {
            format!("{handle}-{count}")
        };
        let Some(text) = crate::approver_key::approver_table(&table, &b64.encode(id), &x, &y)
        else {
            skipped.push(handle);
            continue;
        };
        seen.insert(handle, count);
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&text);
    }
    (out, skipped)
}

/// A change to the enrolled devices that the others are to be told of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Announcement {
    DeviceAdded,
    DeviceRemoved,
}

/// One change waiting to be announced. `id` is its own, so that what was
/// sent can be dropped and nothing that was queued meanwhile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Queued {
    pub id: u64,
    pub change: Announcement,
}

/// Remove the device with `handle`, at the console: how many remain, or
/// `None` if no device has it.
///
/// The announcement is queued first, so that no removal goes untold, then
/// the list is saved, then the ledger line written. A lost phone has to go
/// even with a disk that will take nothing new, so a queue or a ledger that
/// cannot be written stops nothing; it is reported after the removal. A list
/// that was not saved for sure is an error that says so: the device may or
/// may not be gone, and running it again settles it.
pub fn forget_device(
    storage: &dyn Storage,
    handle: &str,
    now: SystemTime,
) -> Result<Option<usize>, String> {
    let devices = storage.load_devices()?;
    let Some(gone) = devices.iter().find(|d| d.handle() == handle) else {
        return Ok(None);
    };
    let kept: Vec<Device> = devices
        .iter()
        .filter(|d| d.handle() != handle)
        .cloned()
        .collect();
    let change = Announcement::DeviceRemoved;
    let queued = storage.queue_announcement(change);
    storage.save_devices(&kept).map_err(|e| {
        format!("it is uncertain whether the device was removed; run forget again: {e}")
    })?;
    let line = LedgerEntry::device_change(change, &gone.name, now);
    let ledgered = storage.append_ledger(&[line]);
    ledgered.and(queued).map_err(|e| {
        format!(
            "the device was removed, but it could not be recorded or queued to be announced: {e}"
        )
    })?;
    Ok(Some(kept.len()))
}

impl Announcement {
    /// The ledger's `kind` for the change.
    pub fn kind(self) -> &'static str {
        match self {
            Announcement::DeviceAdded => "device_added",
            Announcement::DeviceRemoved => "device_removed",
        }
    }
}

impl LedgerEntry {
    /// The line for a change to the enrolled devices: `host` holds the
    /// device's name.
    pub fn device_change(change: Announcement, name: &str, at: SystemTime) -> Self {
        LedgerEntry {
            seq: None,
            at: unix(at),
            kind: change.kind().to_owned(),
            host: name.to_owned(),
            id: None,
            serial: None,
            until: None,
            reason: None,
            context: None,
            category: None,
            caller: None,
        }
    }
}

/// A one-time enrollment code minted at the console by `shoephoned enroll`.
/// Only the SHA-256 of the code is stored, so reading the file does not
/// reveal it. It expires and is deleted on first use or after a few wrong
/// guesses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollCode {
    pub sha256: String,
    pub device_name: String,
    pub expires_at: u64,
    #[serde(default)]
    pub failures: u32,
}

impl EnrollCode {
    pub const TTL_SECS: u64 = 10 * 60;
    pub const MAX_FAILURES: u32 = 5;
}

/// A ledger line. Flattened from [`Event`] to unix seconds and plain strings
/// so the file is greppable and stable across versions.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LedgerEntry {
    /// The entry's 1-based line number in the ledger file. Set only by
    /// [`Storage::read_ledger`](crate::storage::Storage::read_ledger), never written: an entry appended fresh does
    /// not know its own line number, and a client pages backward through
    /// history using the value it read back, not one it made up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    pub at: u64,
    pub kind: String,
    pub host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub until: Option<u64>,
    /// The stated purpose, on the `requested` line only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The requester's session link, on the `requested` line only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    /// Why a job ended without a scope, on the `plan_refused` line only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// The verified caller behind a request, a decline or a kill. Last, so
    /// that a line without one is what it always was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller: Option<String>,
}

impl From<&Event> for LedgerEntry {
    fn from(e: &Event) -> Self {
        let (kind, host, at, id, serial, until) = match e {
            Event::Requested { id, host, at, .. } => ("requested", host, at, Some(*id), None, None),
            Event::Approved {
                id,
                host,
                ends_at,
                at,
            } => ("approved", host, at, Some(*id), None, Some(unix(*ends_at))),
            Event::Declined { id, host, at } => ("declined", host, at, Some(*id), None, None),
            Event::TimedOut { id, host, at } => ("timed_out", host, at, Some(*id), None, None),
            Event::Issued {
                id,
                serial,
                host,
                valid_before,
                at,
            } => (
                "issued",
                host,
                at,
                Some(*id),
                Some(*serial),
                Some(unix(*valid_before)),
            ),
            Event::Killed { id, host, at } => ("killed", host, at, Some(*id), None, None),
        };
        LedgerEntry {
            seq: None,
            at: unix(*at),
            kind: kind.to_owned(),
            host: host.clone(),
            id,
            serial,
            until,
            reason: match e {
                Event::Requested { reason, .. } => Some(reason.clone()),
                _ => None,
            },
            context: match e {
                Event::Requested { context, .. } => context.clone(),
                _ => None,
            },
            category: None,
            caller: None,
        }
    }
}

/// The name for a job's `kind`, one of the three `JobKind::name` returns.
fn job_kind(
    kind: &str,
    trust: &'static str,
    apply: &'static str,
    recipe: &'static str,
) -> &'static str {
    match kind {
        "trust" => trust,
        "apply" => apply,
        "recipe" => recipe,
        other => {
            debug_assert!(false, "unknown job kind {other:?}");
            apply
        }
    }
}

impl From<&JobEvent> for LedgerEntry {
    /// `host` carries the project name, or for a recipe job the recipe's
    /// name (the daemon's configuration never gives one name to both). Only
    /// ids, kinds, times, the stated reason and the refusal category are
    /// copied; nothing that could hold a credential reaches the ledger: no
    /// manifest, no recipe parameter, no result field. A job's approval,
    /// decline, timeout and kill have `job_` kinds of their own, so the
    /// ledger never mixes them up with an SSH window's.
    ///
    /// A recipe job's lines are `recipe_requested`, `recipe_started`,
    /// `recipe_waiting`, `recipe_ran` and `recipe_failed`. Its approval,
    /// refusal, decline, timeout and unknown outcome share `job_approved`,
    /// `plan_refused`, `job_declined`, `job_timed_out` and
    /// `outcome_unknown` with the other job kinds; the id joins them to the
    /// `recipe_requested` line.
    fn from(e: &JobEvent) -> Self {
        let (kind, project, at, id) = match e {
            JobEvent::Requested {
                id,
                project,
                kind,
                at,
                ..
            } => (
                job_kind(
                    kind,
                    "trust_requested",
                    "apply_requested",
                    "recipe_requested",
                ),
                project,
                at,
                Some(id),
            ),
            JobEvent::Started {
                id,
                project,
                kind,
                at,
            } => (
                job_kind(kind, "review_started", "plan_started", "recipe_started"),
                project,
                at,
                Some(id),
            ),
            JobEvent::Waiting {
                id,
                project,
                kind,
                at,
            } => (
                job_kind(kind, "trust_waiting", "apply_waiting", "recipe_waiting"),
                project,
                at,
                Some(id),
            ),
            JobEvent::Refused {
                id, project, at, ..
            } => ("plan_refused", project, at, Some(id)),
            JobEvent::Approved { id, project, at } => ("job_approved", project, at, Some(id)),
            JobEvent::Trusted { id, project, at } => ("trusted", project, at, Some(id)),
            JobEvent::Applied { id, project, at } => ("applied", project, at, Some(id)),
            JobEvent::ApplyFailed { id, project, at } => ("apply_failed", project, at, Some(id)),
            JobEvent::Ran { id, project, at } => ("recipe_ran", project, at, Some(id)),
            JobEvent::RecipeFailed { id, project, at } => ("recipe_failed", project, at, Some(id)),
            JobEvent::OutcomeUnknown { id, project, at } => {
                ("outcome_unknown", project, at, Some(id))
            }
            JobEvent::Unissued { project, at } => ("outcome_unknown", project, at, None),
            JobEvent::Declined { id, project, at } => ("job_declined", project, at, Some(id)),
            JobEvent::TimedOut { id, project, at } => ("job_timed_out", project, at, Some(id)),
            JobEvent::Killed { id, project, at } => ("job_killed", project, at, Some(id)),
        };
        LedgerEntry {
            seq: None,
            at: unix(*at),
            kind: kind.to_owned(),
            host: project.clone(),
            id: id.copied(),
            serial: None,
            until: None,
            reason: match e {
                JobEvent::Requested { reason, .. } => Some(reason.clone()),
                _ => None,
            },
            context: None,
            category: match e {
                JobEvent::Refused { category, .. } => Some(category.clone()),
                _ => None,
            },
            caller: None,
        }
    }
}

impl From<&crate::attest::AttestEvent> for LedgerEntry {
    /// `host` carries the service name. The statement's fields are not
    /// copied: the ledger records that a service asked and how it ended, and
    /// the service keeps its own record of what was approved.
    fn from(e: &crate::attest::AttestEvent) -> Self {
        use crate::attest::AttestEvent as E;
        let (kind, service, at, id) = match e {
            E::Requested {
                id, service, at, ..
            } => ("attest_requested", service, at, id),
            E::Approved { id, service, at } => ("attest_approved", service, at, id),
            E::Declined { id, service, at } => ("attest_declined", service, at, id),
            E::TimedOut { id, service, at } => ("attest_timed_out", service, at, id),
        };
        LedgerEntry {
            seq: None,
            at: unix(*at),
            kind: kind.to_owned(),
            host: service.clone(),
            id: Some(*id),
            serial: None,
            until: None,
            reason: match e {
                E::Requested { reason, .. } => Some(reason.clone()),
                _ => None,
            },
            context: match e {
                E::Requested { context, .. } => context.clone(),
                _ => None,
            },
            category: None,
            caller: None,
        }
    }
}

/// A trusted candidate, durable across restarts: the digest the project's
/// runner may apply from, and the schema it was trusted under.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustRecord {
    pub project: String,
    pub digest: String,
    pub schema: String,
    /// The job that established the trust.
    pub job: u64,
    pub at: u64,
}

/// Drop every trust record whose `trusted` event is not in the ledger,
/// keeping the rest, and return what was dropped. A trust that cannot be
/// shown in the audit trail is not trusted. The daemon runs this at startup.
pub fn reconcile_trusted(storage: &dyn Storage) -> Result<Vec<TrustRecord>, String> {
    // Only what the records' jobs need: the ledger grows for ever, and a
    // start must not read all of it where that costs.
    let jobs: BTreeSet<u64> = storage.load_trusted()?.iter().map(|r| r.job).collect();
    if jobs.is_empty() {
        return Ok(Vec::new());
    }
    let facts = storage.ledger_facts(&jobs)?;
    let mut dropped = Vec::new();
    storage.update_trusted(&mut |records| {
        let (kept, gone) = reconcile(std::mem::take(records), &facts);
        *records = kept;
        dropped = gone;
        Ok(())
    })?;
    Ok(dropped)
}

/// Split `records` into those with a `trusted` ledger entry for their
/// project and job, and those without.
fn reconcile(
    records: Vec<TrustRecord>,
    facts: &LedgerFacts,
) -> (Vec<TrustRecord>, Vec<TrustRecord>) {
    records
        .into_iter()
        .partition(|r| facts.trusted.contains(&(r.job, r.project.clone())))
}

pub fn unix(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn sha256_hex(s: &str) -> String {
    use ssh_key::sha2::{Digest, Sha256};
    Sha256::digest(s.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn record(project: &str, digest: &str) -> TrustRecord {
        TrustRecord {
            project: project.into(),
            digest: digest.into(),
            schema: "s".repeat(64),
            job: 3,
            at: 1_800_000_000,
        }
    }

    #[test]
    fn a_ledger_line_without_a_caller_is_byte_identical_to_before() {
        let entry = LedgerEntry::from(&Event::Killed {
            id: 7,
            host: "web01".into(),
            at: UNIX_EPOCH + Duration::from_secs(1_000),
        });
        assert_eq!(
            serde_json::to_string(&entry).unwrap(),
            r#"{"at":1000,"kind":"killed","host":"web01","id":7}"#
        );
    }

    #[test]
    fn reconcile_drops_trust_without_a_ledger_entry() {
        let entry = |kind: &str, project: &str, id: u64| LedgerEntry {
            seq: None,
            at: 1,
            kind: kind.into(),
            host: project.into(),
            id: Some(id),
            serial: None,
            until: None,
            reason: None,
            context: None,
            category: None,
            caller: None,
        };
        let mut with = record("web", "d");
        with.job = 7;
        let mut without = record("db", "d");
        without.job = 8;
        let ledger = [
            entry("trusted", "web", 7),
            entry("trust_requested", "db", 8),
        ];
        let mut facts = LedgerFacts::default();
        for line in &ledger {
            facts.record(line);
        }
        let (kept, dropped) = reconcile(vec![with.clone(), without.clone()], &facts);
        assert_eq!(kept, vec![with]);
        assert_eq!(dropped, vec![without]);
    }

    #[test]
    fn job_events_map_to_ledger_kinds() {
        let at = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let p = || "web".to_owned();
        let cases: Vec<(JobEvent, &str)> = vec![
            (
                JobEvent::Requested {
                    id: 1,
                    project: p(),
                    kind: "trust",
                    reason: "why".into(),
                    at,
                },
                "trust_requested",
            ),
            (
                JobEvent::Requested {
                    id: 1,
                    project: p(),
                    kind: "apply",
                    reason: "why".into(),
                    at,
                },
                "apply_requested",
            ),
            (
                JobEvent::Started {
                    id: 1,
                    project: p(),
                    kind: "trust",
                    at,
                },
                "review_started",
            ),
            (
                JobEvent::Started {
                    id: 1,
                    project: p(),
                    kind: "apply",
                    at,
                },
                "plan_started",
            ),
            (
                JobEvent::Waiting {
                    id: 1,
                    project: p(),
                    kind: "trust",
                    at,
                },
                "trust_waiting",
            ),
            (
                JobEvent::Waiting {
                    id: 1,
                    project: p(),
                    kind: "apply",
                    at,
                },
                "apply_waiting",
            ),
            (
                JobEvent::Refused {
                    id: 1,
                    project: p(),
                    category: "tf_error".into(),
                    at,
                },
                "plan_refused",
            ),
            (
                JobEvent::Approved {
                    id: 1,
                    project: p(),
                    at,
                },
                "job_approved",
            ),
            (
                JobEvent::Trusted {
                    id: 1,
                    project: p(),
                    at,
                },
                "trusted",
            ),
            (
                JobEvent::Applied {
                    id: 1,
                    project: p(),
                    at,
                },
                "applied",
            ),
            (
                JobEvent::ApplyFailed {
                    id: 1,
                    project: p(),
                    at,
                },
                "apply_failed",
            ),
            (
                JobEvent::OutcomeUnknown {
                    id: 1,
                    project: p(),
                    at,
                },
                "outcome_unknown",
            ),
            (
                JobEvent::Declined {
                    id: 1,
                    project: p(),
                    at,
                },
                "job_declined",
            ),
            (
                JobEvent::TimedOut {
                    id: 1,
                    project: p(),
                    at,
                },
                "job_timed_out",
            ),
            (
                JobEvent::Killed {
                    id: 1,
                    project: p(),
                    at,
                },
                "job_killed",
            ),
        ];
        for (event, kind) in &cases {
            let entry = LedgerEntry::from(event);
            assert_eq!(entry.kind, *kind);
            assert_eq!(entry.host, "web");
            assert_eq!(entry.id, Some(1));
            assert_eq!(entry.at, 1_800_000_000);
            let wants_reason = kind.ends_with("_requested");
            assert_eq!(entry.reason.is_some(), wants_reason, "{kind}");
            assert_eq!(entry.category.is_some(), *kind == "plan_refused", "{kind}");
        }
    }
}
