// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! Where the daemon keeps what must outlive it: the operations it needs, not
//! a file system.
//!
//! The order of writes is the daemon's and is the same everywhere: the
//! ledger first, then the id counter, then the state.

use std::collections::BTreeSet;

use crate::grant::LedgerFacts;
use crate::store::{Device, EnrollCode, LedgerEntry, TrustRecord};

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

    fn load_enroll_code(&self) -> Result<Option<EnrollCode>, String>;

    fn save_enroll_code(&self, code: &EnrollCode) -> Result<(), String>;

    /// Remove the enrollment code. Only "already gone" is not an error.
    fn clear_enroll_code(&self) -> Result<(), String>;

    /// Run `f`, once, and keep all of its writes or none. A store with no
    /// transaction runs `f` directly.
    fn atomic(&self, f: &mut dyn FnMut() -> Result<(), String>) -> Result<(), String>;
}
