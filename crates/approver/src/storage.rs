// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! Where the daemon keeps what must outlive it: the operations it needs, not
//! a file system.
//!
//! The order of writes is the daemon's and is the same everywhere: the
//! ledger first, then the id counter, then the state.

use std::collections::BTreeSet;

use crate::grant::LedgerFacts;
use crate::store::{Announcement, Device, EnrollCode, LedgerEntry, Queued, TrustRecord};

/// `name` if it is one a blob may have: 1 to 64 of `a-z`, `0-9` and `-`, so
/// that no store can be led outside its own place by one.
pub fn blob_name(name: &str) -> Result<&str, String> {
    let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    if (1..=64).contains(&name.len()) && name.bytes().all(plain) {
        Ok(name)
    } else {
        Err("that is not a blob name".to_owned())
    }
}

/// The daemon's storage.
pub trait Storage: Send + Sync {
    /// The saved state as [`Storage::save_state`] wrote it, or `None` when
    /// there is none.
    fn load_state(&self) -> Result<Option<String>, String>;

    fn save_state(&self, json: &str) -> Result<(), String>;

    /// Remove the saved state, so the next start has nothing open. Absent
    /// already is success.
    fn clear_state(&self) -> Result<(), String>;

    /// Add lines to the ledger. `Ok` means they are durable, or will be if
    /// the surrounding [`Storage::atomic`] succeeds.
    fn append_ledger(&self, entries: &[LedgerEntry]) -> Result<(), String>;

    /// Up to `limit` entries with a `seq` (from 1) below `before`, or the
    /// newest ones when `before` is `None`, oldest first.
    fn read_ledger(&self, before: Option<u64>, limit: usize) -> Result<Vec<LedgerEntry>, String>;

    /// What the ledger says about the ids in `ids`, and about no other, so
    /// that a store need not read the whole ledger to answer.
    fn ledger_facts(&self, ids: &BTreeSet<u64>) -> Result<LedgerFacts, String>;

    /// The next id and serial to hand out.
    fn load_next_id(&self) -> Result<u64, String>;

    fn save_next_id(&self, next_id: u64) -> Result<(), String>;

    /// Stored JSON is read with [`crate::store::parse_devices`].
    fn load_devices(&self) -> Result<Vec<Device>, String>;

    fn save_devices(&self, devices: &[Device]) -> Result<(), String>;

    fn load_trusted(&self) -> Result<Vec<TrustRecord>, String>;

    /// Replace the trust records without reading them first. Anything that
    /// changes them while a daemon may be running uses
    /// [`Storage::update_trusted`].
    fn save_trusted(&self, records: &[TrustRecord]) -> Result<(), String>;

    /// Change the trust records so that no other writer's change is lost. `f`
    /// edits them in place; when it fails, they are left as they were and its
    /// error is returned.
    fn update_trusted(
        &self,
        f: &mut dyn FnMut(&mut Vec<TrustRecord>) -> Result<(), String>,
    ) -> Result<(), String>;

    /// Keep `bytes` under `name`, replacing what was there. A blob is one
    /// large item (a trust job's archive, a display text) kept outside the
    /// state, and as private as the state. A name that [`blob_name`] refuses
    /// is an error.
    fn save_blob(&self, name: &str, bytes: &[u8]) -> Result<(), String>;

    /// The blob, or `None` when there is none of that name.
    fn load_blob(&self, name: &str) -> Result<Option<Vec<u8>>, String>;

    /// Remove a blob. Absent already is success.
    fn remove_blob(&self, name: &str) -> Result<(), String>;

    /// Every blob held. A store may clear away here what an interrupted
    /// write left behind.
    fn blob_names(&self) -> Result<Vec<String>, String>;

    fn load_enroll_code(&self) -> Result<Option<EnrollCode>, String>;

    fn save_enroll_code(&self, code: &EnrollCode) -> Result<(), String>;

    /// Remove the enrollment code. Only "already gone" is not an error.
    fn clear_enroll_code(&self) -> Result<(), String>;

    /// The key that seals a sign-in in progress: 32 random bytes, private,
    /// made on the first call and the same until it is replaced.
    fn load_or_create_seal_key(&self) -> Result<[u8; 32], String>;

    /// Make a new key in place of the old one, so that nothing sealed before
    /// opens: for a daemon that does not know every sign-in that was used.
    fn replace_seal_key(&self) -> Result<[u8; 32], String>;

    /// Keep a device change to be announced by a daemon that can send it.
    fn queue_announcement(&self, announcement: Announcement) -> Result<(), String>;

    /// What waits to be announced, oldest first. It stays until
    /// [`Storage::drop_announcements`], so a stop loses none.
    fn load_announcements(&self) -> Result<Vec<Queued>, String>;

    /// Forget the ones with these ids, which have been handed to the sender,
    /// and no other.
    fn drop_announcements(&self, ids: &[u64]) -> Result<(), String>;

    /// Run `f`, once, and keep all of its writes or none. A store with no
    /// transaction runs `f` directly.
    fn atomic(&self, f: &mut dyn FnMut() -> Result<(), String>) -> Result<(), String>;
}
