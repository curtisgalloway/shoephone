// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The daemon's storage in the Durable Object's SQLite database.
//!
//! [`Storage::atomic`] is the runtime's `transactionSync`. A statement the
//! database refuses inside one, a read as much as a write, fails the whole of
//! it, whatever the core does with that one error: to the core an unread
//! document can look like an absent one. Then this storage is broken: what the daemon
//! holds in memory may be ahead of what was kept, so every later call on it
//! fails, and the object drops the daemon and everything it answered.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::sync::Arc;

use shoephone_approver::ca::OsEntropy;
use shoephone_approver::grant::{Entropy, LedgerFacts};
use shoephone_approver::storage::{Storage, blob_name};
use shoephone_approver::store::{
    Announcement, Device, EnrollCode, LedgerEntry, Queued, TrustRecord, parse_devices,
};
use worker::{SqlStorageValue as Value, send::SendWrapper};

use crate::parts::{self, Parts, exact, from_sql};

/// The tables. A part's row is found by its primary key alone, so writing
/// one counts one row.
const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS docs (name TEXT NOT NULL, part INTEGER NOT NULL, \
     bytes BLOB NOT NULL, PRIMARY KEY (name, part)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS blobs (name TEXT NOT NULL, part INTEGER NOT NULL, \
     bytes BLOB NOT NULL, PRIMARY KEY (name, part)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS ledger (seq INTEGER PRIMARY KEY, id INTEGER, \
     kind TEXT NOT NULL, json TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS ledger_id ON ledger (id)",
];

/// The most `?` one statement is given: the database takes 100.
const MOST_BOUND: usize = 100;

#[derive(Default)]
struct Flags {
    /// How many transactions are open.
    depth: u32,
    /// The database refused a statement inside the outermost open one.
    refused: bool,
    broken: bool,
    retired: bool,
}

/// One daemon's view of the object's database. Clones share the flags.
#[derive(Clone)]
pub struct DurableStorage(Arc<SendWrapper<Inner>>);

struct Inner {
    storage: worker::Storage,
    flags: RefCell<Flags>,
    meter: Meter,
}

/// The rows one object has written, and in a test build the write it is told
/// to fail.
#[derive(Clone, Default)]
pub struct Meter(Arc<SendWrapper<Counts>>);

#[derive(Default)]
struct Counts {
    rows: Cell<u64>,
    /// Those of them that setting the alarm cost.
    alarms: Cell<u64>,
    #[cfg(feature = "test-hooks")]
    fault: RefCell<Option<Fault>>,
    /// What the storage has logged.
    #[cfg(feature = "test-hooks")]
    said: RefCell<Vec<String>>,
}

/// A statement to make fail: each write to `table`, or with `read` each read
/// of it, of the row named `name` when one is given.
#[cfg(feature = "test-hooks")]
#[derive(serde::Deserialize)]
pub struct Fault {
    pub table: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub read: bool,
    /// Refuse the first such statement only, so that what comes after it
    /// would be kept if nothing undid the call.
    #[serde(default)]
    pub once: bool,
    /// Panic rather than answer with an error.
    #[serde(default)]
    pub panic: bool,
}

impl Meter {
    #[cfg(feature = "test-hooks")]
    pub fn rows_written(&self) -> u64 {
        self.0.rows.get()
    }

    #[cfg(feature = "test-hooks")]
    pub fn alarm_rows(&self) -> u64 {
        self.0.alarms.get()
    }

    #[cfg(feature = "test-hooks")]
    pub fn said(&self) -> Vec<String> {
        self.0.said.borrow().clone()
    }

    /// A line of the storage's own for the log.
    fn say(&self, line: &str) {
        #[cfg(feature = "test-hooks")]
        self.0.said.borrow_mut().push(line.to_owned());
        worker::console_log!("{line}");
    }

    /// The row that setting the alarm writes.
    pub fn set_alarm(&self) {
        self.0.alarms.set(self.0.alarms.get() + 1);
        self.wrote(1);
    }

    pub fn wrote(&self, rows: usize) {
        self.0.rows.set(self.0.rows.get() + rows as u64);
    }

    /// Fail, from now until it is taken back, every statement `fault` names.
    #[cfg(feature = "test-hooks")]
    pub fn set_fault(&self, fault: Option<Fault>) {
        *self.0.fault.borrow_mut() = fault;
    }

    #[cfg(feature = "test-hooks")]
    fn fault(&self, query: &str, bound: &[Value]) -> Result<(), String> {
        let mut fault = self.0.fault.borrow_mut();
        let Some(f) = fault.as_ref() else {
            return Ok(());
        };
        let table = query.split_whitespace().any(|word| word == f.table);
        let named = f.name.as_ref().is_none_or(|n| {
            bound
                .iter()
                .any(|v| matches!(v, Value::String(s) if s == n))
        });
        if table && named && query.starts_with("SELECT") == f.read {
            assert!(!f.panic, "a test made this statement panic");
            if f.once {
                *fault = None;
            }
            return Err("a test made this statement fail".to_owned());
        }
        Ok(())
    }

    #[cfg(not(feature = "test-hooks"))]
    fn fault(&self, _query: &str, _bound: &[Value]) -> Result<(), String> {
        Ok(())
    }
}

impl DurableStorage {
    pub fn new(storage: worker::Storage, meter: Meter) -> Result<Self, String> {
        let this = Self(Arc::new(SendWrapper::new(Inner {
            storage,
            flags: RefCell::default(),
            meter,
        })));
        for statement in SCHEMA {
            this.write(statement, Vec::new())?;
        }
        Ok(this)
    }

    /// Whether nothing more is read or written through this: a transaction
    /// failed, so whoever used it may hold what was not kept, or it was
    /// [retired](Self::retire).
    pub fn broken(&self) -> bool {
        self.0.flags.borrow().broken
    }

    /// The daemon that writes through this has been dropped. A call still
    /// inside it must change nothing.
    pub fn retire(&self) {
        let mut flags = self.0.flags.borrow_mut();
        flags.broken = true;
        flags.retired = true;
    }

    pub fn retired(&self) -> bool {
        self.0.flags.borrow().retired
    }

    /// The document `name`, for the test routes.
    #[cfg(feature = "test-hooks")]
    pub fn kept(&self, name: &str) -> Result<Option<Vec<u8>>, String> {
        self.load_doc(name)
    }

    #[cfg(feature = "test-hooks")]
    pub fn keep(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        self.save_doc(name, bytes)
    }

    #[cfg(feature = "test-hooks")]
    pub fn forget(&self, name: &str) -> Result<(), String> {
        self.remove_doc(name)
    }

    #[cfg(feature = "test-hooks")]
    pub fn forget_lines(&self, kind: &str) -> Result<(), String> {
        self.write("DELETE FROM ledger WHERE kind = ?", vec![kind.into()])
    }

    fn rows(&self, query: &str, bound: Vec<Value>) -> Result<Vec<Vec<Value>>, String> {
        if self.broken() {
            return Err("this daemon reads and writes no more".to_owned());
        }
        let fault = self.0.meter.fault(query, &bound);
        let run = || -> worker::Result<(Vec<Vec<Value>>, usize)> {
            let cursor = self.0.storage.sql().exec(query, bound)?;
            let rows = cursor.raw().collect::<worker::Result<Vec<_>>>()?;
            Ok((rows, cursor.rows_written()))
        };
        let done = fault.and_then(|()| run().map_err(|e| e.to_string()));
        if done.is_err() {
            self.refuse();
        }
        let (rows, written) = done?;
        self.0.meter.wrote(written);
        Ok(rows)
    }

    /// Fail the transaction that is open, if one is.
    fn refuse(&self) {
        let mut flags = self.0.flags.borrow_mut();
        flags.refused |= flags.depth > 0;
    }

    /// `id` as the database is given it. One it cannot keep counts as a
    /// statement it refused: the step is undone, whatever the core does with
    /// the error, rather than half of it kept.
    fn exact(&self, id: u64) -> Result<f64, String> {
        exact(id).inspect_err(|_| self.refuse())
    }

    fn write(&self, query: &str, bound: Vec<Value>) -> Result<(), String> {
        self.rows(query, bound).map(drop)
    }

    /// `f` inside a transaction, or a savepoint of the one that is open.
    fn transaction<T>(&self, f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
        if self.broken() {
            return Err("this daemon reads and writes no more".to_owned());
        }
        {
            let mut flags = self.0.flags.borrow_mut();
            if flags.depth == 0 {
                flags.refused = false;
            }
            flags.depth += 1;
        }
        let out = self.0.storage.transaction_sync(|| {
            let out = f().map_err(worker::Error::RustError)?;
            if self.0.flags.borrow().refused {
                let why = "the database refused a statement";
                return Err(worker::Error::RustError(why.to_owned()));
            }
            Ok(out)
        });
        self.0.flags.borrow_mut().depth -= 1;
        out.map_err(|e| e.to_string())
    }

    fn docs(&self) -> Table<'_> {
        Table(self, "docs")
    }

    fn blobs(&self) -> Table<'_> {
        Table(self, "blobs")
    }

    fn load_doc(&self, name: &str) -> Result<Option<Vec<u8>>, String> {
        parts::load(&self.docs(), name)
    }

    fn save_doc(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        self.transaction(|| parts::save(&self.docs(), name, bytes))
    }

    fn remove_doc(&self, name: &str) -> Result<(), String> {
        parts::remove(&self.docs(), name)
    }

    fn load_json<T: serde::de::DeserializeOwned>(&self, name: &str) -> Result<Option<T>, String> {
        self.load_doc(name)?
            .map(|b| serde_json::from_slice(&b).map_err(|e| format!("parsing {name}: {e}")))
            .transpose()
    }

    fn save_json<T: serde::Serialize + ?Sized>(&self, name: &str, value: &T) -> Result<(), String> {
        let json = serde_json::to_vec(value).map_err(|e| e.to_string())?;
        self.save_doc(name, &json)
    }

    fn highest_ledger_id(&self) -> Result<Option<u64>, String> {
        let rows = self.rows("SELECT MAX(id) FROM ledger", Vec::new())?;
        match rows.first().and_then(|r| r.first()) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => integer(v).map(Some),
        }
    }
}

/// An id as the database answered it.
fn integer(value: &Value) -> Result<u64, String> {
    match value {
        Value::Integer(i) => from_sql(*i as f64),
        Value::Float(f) => from_sql(*f),
        _ => Err("the database answered no number".to_owned()),
    }
}

fn text(value: Option<&Value>) -> Result<&str, String> {
    match value {
        Some(Value::String(s)) => Ok(s),
        _ => Err("the database answered no text".to_owned()),
    }
}

/// `docs` or `blobs`.
struct Table<'a>(&'a DurableStorage, &'static str);

impl Parts for Table<'_> {
    fn part(&self, name: &str, part: u32) -> Result<Option<Vec<u8>>, String> {
        let query = format!("SELECT bytes FROM {} WHERE name = ? AND part = ?", self.1);
        let rows = self
            .0
            .rows(&query, vec![name.into(), (part as i32).into()])?;
        match rows.into_iter().next().and_then(|r| r.into_iter().next()) {
            None => Ok(None),
            Some(Value::Blob(bytes)) => Ok(Some(bytes)),
            Some(_) => Err("the database answered no bytes".to_owned()),
        }
    }

    fn put(&self, name: &str, part: u32, bytes: &[u8]) -> Result<(), String> {
        let query = format!(
            "INSERT INTO {} (name, part, bytes) VALUES (?, ?, ?) \
             ON CONFLICT (name, part) DO UPDATE SET bytes = excluded.bytes",
            self.1
        );
        let bound = vec![name.into(), (part as i32).into(), bytes.to_vec().into()];
        self.0.write(&query, bound)
    }

    fn truncate(&self, name: &str, from: u32) -> Result<(), String> {
        let query = format!("DELETE FROM {} WHERE name = ? AND part >= ?", self.1);
        self.0
            .write(&query, vec![name.into(), (from as i32).into()])
    }
}

impl Storage for DurableStorage {
    fn load_state(&self) -> Result<Option<String>, String> {
        // Bytes that are not text are ignored, as a damaged file is.
        Ok(self
            .load_doc("state")?
            .and_then(|b| String::from_utf8(b).ok()))
    }

    fn save_state(&self, json: &str) -> Result<(), String> {
        self.save_doc("state", json.as_bytes())
    }

    fn clear_state(&self) -> Result<(), String> {
        self.remove_doc("state")
    }

    fn append_ledger(&self, entries: &[LedgerEntry]) -> Result<(), String> {
        if entries.is_empty() {
            return Ok(());
        }
        self.transaction(|| {
            for entry in entries {
                let id = entry.id.map(|id| self.exact(id)).transpose()?;
                let json = serde_json::to_string(entry).map_err(|e| e.to_string())?;
                self.write(
                    "INSERT INTO ledger (id, kind, json) VALUES (?, ?, ?)",
                    vec![id.into(), entry.kind.as_str().into(), json.into()],
                )?;
            }
            Ok(())
        })
    }

    fn read_ledger(&self, before: Option<u64>, limit: usize) -> Result<Vec<LedgerEntry>, String> {
        let before = exact(before.map_or((1 << 53) - 1, |b| b.min((1 << 53) - 1)))?;
        let limit = exact(u64::try_from(limit).map_or((1 << 53) - 1, |l| l.min((1 << 53) - 1)))?;
        let rows = self.rows(
            "SELECT seq, json FROM ledger WHERE seq < ? ORDER BY seq DESC LIMIT ?",
            vec![before.into(), limit.into()],
        )?;
        let mut entries = Vec::with_capacity(rows.len());
        for row in rows.iter().rev() {
            let seq = integer(row.first().ok_or("a row with no columns")?)?;
            // A line that does not parse is passed over, as on files.
            if let Ok(mut entry) = serde_json::from_str::<LedgerEntry>(text(row.get(1))?) {
                entry.seq = Some(seq);
                entries.push(entry);
            }
        }
        Ok(entries)
    }

    fn ledger_facts(&self, ids: &BTreeSet<u64>) -> Result<LedgerFacts, String> {
        let mut facts = LedgerFacts::default();
        let ids: Vec<u64> = ids.iter().copied().collect();
        for some in ids.chunks(MOST_BOUND) {
            let bound = some
                .iter()
                .map(|id| self.exact(*id).map(Value::from))
                .collect::<Result<Vec<_>, _>>()?;
            let marks = vec!["?"; some.len()].join(",");
            let query = format!("SELECT json FROM ledger WHERE id IN ({marks}) ORDER BY seq");
            for row in self.rows(&query, bound)? {
                if let Ok(entry) = serde_json::from_str::<LedgerEntry>(text(row.first())?) {
                    facts.record(&entry);
                }
            }
        }
        Ok(facts)
    }

    fn load_next_id(&self) -> Result<u64, String> {
        match self.load_json("next_id")? {
            Some(id) => Ok(id),
            None => Ok(self.highest_ledger_id()?.map_or(1, |n| n + 1)),
        }
    }

    fn save_next_id(&self, next_id: u64) -> Result<(), String> {
        self.exact(next_id)?;
        self.save_json("next_id", &next_id)
    }

    fn load_devices(&self) -> Result<Vec<Device>, String> {
        let Some(bytes) = self.load_doc("devices")? else {
            return Ok(Vec::new());
        };
        parse_devices(&bytes, &|line| worker::console_log!("{line}"))
            .map_err(|e| format!("parsing devices: {e}"))
    }

    fn save_devices(&self, devices: &[Device]) -> Result<(), String> {
        self.save_json("devices", devices)
    }

    fn load_trusted(&self) -> Result<Vec<TrustRecord>, String> {
        Ok(self.load_json("trusted")?.unwrap_or_default())
    }

    fn save_trusted(&self, records: &[TrustRecord]) -> Result<(), String> {
        self.save_json("trusted", records)
    }

    fn update_trusted(
        &self,
        f: &mut dyn FnMut(&mut Vec<TrustRecord>) -> Result<(), String>,
    ) -> Result<(), String> {
        // One thread, and no await: nothing writes between the two.
        let mut records = self.load_trusted()?;
        let before = records.clone();
        f(&mut records)?;
        if records == before {
            return Ok(());
        }
        self.save_trusted(&records)
    }

    fn save_blob(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        let name = blob_name(name)?;
        self.transaction(|| parts::save(&self.blobs(), name, bytes))
    }

    fn load_blob(&self, name: &str) -> Result<Option<Vec<u8>>, String> {
        parts::load(&self.blobs(), blob_name(name)?)
    }

    fn remove_blob(&self, name: &str) -> Result<(), String> {
        parts::remove(&self.blobs(), blob_name(name)?)
    }

    fn blob_names(&self) -> Result<Vec<String>, String> {
        self.rows("SELECT name FROM blobs WHERE part = 0", Vec::new())?
            .iter()
            .map(|row| text(row.first()).map(str::to_owned))
            .collect()
    }

    fn load_enroll_code(&self) -> Result<Option<EnrollCode>, String> {
        self.load_json("enroll-code")
    }

    fn save_enroll_code(&self, code: &EnrollCode) -> Result<(), String> {
        self.save_json("enroll-code", code)
    }

    fn clear_enroll_code(&self) -> Result<(), String> {
        self.remove_doc("enroll-code")
    }

    fn load_or_create_seal_key(&self) -> Result<[u8; 32], String> {
        match self.load_doc("seal-key")? {
            Some(key) => key.try_into().map_err(|_| "seal-key: not 32 bytes".into()),
            None => self.replace_seal_key(),
        }
    }

    fn replace_seal_key(&self) -> Result<[u8; 32], String> {
        let mut key = [0u8; 32];
        OsEntropy.fill(&mut key);
        self.save_doc("seal-key", &key)?;
        Ok(key)
    }

    fn queue_announcement(&self, change: Announcement) -> Result<(), String> {
        let mut bytes = [0u8; 8];
        OsEntropy.fill(&mut bytes);
        // Below 2^53, so that it is exact wherever it is read.
        let id = u64::from_le_bytes(bytes) >> 11;
        // As on files: a queue that cannot be read is an error, and what is
        // new must get out, so one that does not parse is replaced.
        let mut waiting: Vec<Queued> = match self.load_doc("announcements")? {
            None => Vec::new(),
            Some(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|e| {
                self.0.meter.say(&format!(
                    "shoephoned: replacing the announcement queue: {e}"
                ));
                Vec::new()
            }),
        };
        waiting.push(Queued { id, change });
        self.save_json("announcements", &waiting)
    }

    fn load_announcements(&self) -> Result<Vec<Queued>, String> {
        Ok(self.load_json("announcements")?.unwrap_or_default())
    }

    fn drop_announcements(&self, ids: &[u64]) -> Result<(), String> {
        let mut waiting = self.load_announcements()?;
        waiting.retain(|q| !ids.contains(&q.id));
        self.save_json("announcements", &waiting)
    }

    fn atomic(&self, f: &mut dyn FnMut() -> Result<(), String>) -> Result<(), String> {
        let outermost = self.0.flags.borrow().depth == 0;
        let done = self.transaction(f);
        if done.is_err() && outermost {
            self.0.flags.borrow_mut().broken = true;
        }
        done
    }
}
