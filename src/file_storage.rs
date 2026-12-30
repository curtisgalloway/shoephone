// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The daemon's storage as files in the root-only state directory, and what
//! the console verbs do to them.

use std::collections::{BTreeSet, VecDeque};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use ssh_key::rand_core::{OsRng, RngCore};

use crate::grant::LedgerFacts;
use crate::storage::{Storage, blob_name};
use crate::store::{
    self, Announcement, Device, EnrollCode, LedgerEntry, Queued, TrustRecord, parse_devices, unix,
};

/// Why [`FileStorage::lock`] did not return a lock.
#[derive(Debug)]
pub enum LockError {
    /// Another process holds it.
    Held,
    /// It cannot be had here, such as on a file system without locks.
    Unavailable(String),
}

#[derive(Debug, Clone)]
pub struct FileStorage {
    dir: PathBuf,
    /// Held over every change to the announcement queue, for a file system
    /// that has no lock to take. True once that has been said.
    queue: Arc<Mutex<bool>>,
}

impl FileStorage {
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            queue: Arc::default(),
        }
    }

    /// Take the state directory for one daemon, until the returned file is
    /// dropped. A second daemon on it would rewrite the state and remove
    /// blobs by its own configuration.
    ///
    /// It does not create the directory: a missing one is a mistake in the
    /// configuration, which the daemon's own start reports.
    pub fn lock(&self) -> Result<File, LockError> {
        use std::os::unix::fs::OpenOptionsExt;
        let path = self.dir.join("lock");
        let unavailable =
            |e: std::io::Error| LockError::Unavailable(format!("locking {}: {e}", path.display()));
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(unavailable)?;
        match file.try_lock() {
            Ok(()) => Ok(file),
            Err(TryLockError::WouldBlock) => Err(LockError::Held),
            Err(TryLockError::Error(e)) => Err(unavailable(e)),
        }
    }

    /// Remove the temp files of state, blob, seal key and queue writes that
    /// a stop left unfinished. Only for the holder of [`FileStorage::lock`]:
    /// another daemon's write may be in progress. The console writes the
    /// queue without that lock, so its temp files go only under the queue's
    /// own, and stay where there is none to take.
    pub fn remove_temp_files(&self) -> Result<(), String> {
        remove_files(&self.dir, |name| {
            let seal = ["seal.key.", "seal.key.tmp.", "seal.tmp."]
                .iter()
                .any(|p| name.strip_prefix(p).is_some_and(is_pid));
            seal || (name.starts_with("state.") && name.contains("tmp."))
        })?;
        remove_files(&self.blobs_dir(), |name| name.contains("tmp."))?;
        let queue = |name: &str| name.strip_prefix("announcements.tmp.").is_some_and(is_pid);
        // Looked for first, so that a start makes no lock file for nothing.
        let left = fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .any(|entry| queue(&entry.file_name().to_string_lossy()));
        if left && let Ok(_lock) = self.locked("announcements.lock") {
            remove_files(&self.dir, queue)?;
        }
        Ok(())
    }

    fn devices_path(&self) -> PathBuf {
        self.dir.join("devices.json")
    }

    fn trusted_path(&self) -> PathBuf {
        self.dir.join("trusted.json")
    }

    fn enroll_path(&self) -> PathBuf {
        self.dir.join("enroll-code.json")
    }

    fn ledger_path(&self) -> PathBuf {
        self.dir.join("ledger.jsonl")
    }

    fn next_id_path(&self) -> PathBuf {
        self.dir.join("next_id")
    }

    fn state_path(&self) -> PathBuf {
        self.dir.join("state.json")
    }

    fn seal_key_path(&self) -> PathBuf {
        self.dir.join("seal.key")
    }

    fn announcements_path(&self) -> PathBuf {
        self.dir.join("announcements.json")
    }

    fn blobs_dir(&self) -> PathBuf {
        self.dir.join("blobs")
    }

    fn blob_path(&self, name: &str) -> Result<PathBuf, String> {
        Ok(self.blobs_dir().join(blob_name(name)?))
    }

    /// The persisted id/serial counter, so a restart does not reuse an id
    /// or serial already written to the ledger.
    ///
    /// When the file is absent the count cannot simply start at 1. That is
    /// right for a fresh state directory and wrong for an upgrade from
    /// before this file existed, because the installer preserves
    /// `/var/lib/shoephone`: the ledger comes through the upgrade holding
    /// ids that a counter restarting at 1 would hand out a second time, and
    /// two different certificates under one id is exactly what the ledger
    /// exists to prevent. So an absent file is answered from the ledger
    /// instead — one id past the highest it already names.
    pub fn load_next_id(&self) -> Result<u64, String> {
        let path = self.next_id_path();
        match fs::read_to_string(&path) {
            Ok(text) => text
                .trim()
                .parse()
                .map_err(|e| format!("parsing {}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok(self.highest_ledger_id()?.map_or(1, |n| n + 1))
            }
            Err(e) => Err(format!("reading {}: {e}", path.display())),
        }
    }

    /// The largest id any ledger line names, or `None` for no ledger and for
    /// a ledger whose lines predate ids (`id` was added later, so those
    /// lines carry `null` and are not a gap to be filled).
    ///
    /// Unlike [`FileStorage::read_ledger`], an unreadable file is an error rather
    /// than an empty result. A read that fails here would silently answer
    /// "start at 1" and resume the very id reuse this exists to stop, so it
    /// fails closed and the daemon refuses to start. An individual line that
    /// does not parse is still skipped: one torn by a crash mid-write must
    /// not hold up the count, and it cannot hide a larger id than the lines
    /// around it.
    fn highest_ledger_id(&self) -> Result<Option<u64>, String> {
        let path = self.ledger_path();
        let file = match fs::File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("opening {}: {e}", path.display())),
        };
        let mut highest = None;
        for line in BufReader::new(file).lines() {
            let line = line.map_err(|e| format!("reading {}: {e}", path.display()))?;
            if line.trim().is_empty() {
                continue;
            }
            let entry: LedgerEntry = match serde_json::from_str(&line) {
                Ok(e) => e,
                Err(_) => continue,
            };
            highest = highest.max(entry.id);
        }
        Ok(highest)
    }

    pub fn save_next_id(&self, next_id: u64) -> Result<(), String> {
        write_atomic(&self.next_id_path(), next_id.to_string().as_bytes())
    }

    /// What the ledger says about the ids in `ids`, for checking a saved
    /// state against (see [`crate::grant::Grants::restore`]). Streams
    /// the file, so memory is bounded by the number of ids, not the ledger's
    /// size.
    ///
    /// Like [`FileStorage::highest_ledger_id`], an unreadable ledger is an error:
    /// answering "no facts" would not open anything, but it would hide why
    /// every saved window was dropped. A line that does not parse is
    /// skipped.
    pub fn ledger_facts(&self, ids: &BTreeSet<u64>) -> Result<LedgerFacts, String> {
        let path = self.ledger_path();
        let mut facts = LedgerFacts::default();
        let file = match fs::File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(facts),
            Err(e) => return Err(format!("opening {}: {e}", path.display())),
        };
        for line in BufReader::new(file).lines() {
            let line = line.map_err(|e| format!("reading {}: {e}", path.display()))?;
            let Ok(entry) = serde_json::from_str::<LedgerEntry>(&line) else {
                continue;
            };
            if entry.id.is_some_and(|id| ids.contains(&id)) {
                facts.record(&entry);
            }
        }
        Ok(facts)
    }

    pub fn load_devices(&self) -> Result<Vec<Device>, String> {
        let path = self.devices_path();
        match fs::read(&path) {
            Ok(bytes) => parse_devices(&bytes, &|line| eprintln!("{line}"))
                .map_err(|e| format!("parsing {}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(format!("reading {}: {e}", path.display())),
        }
    }

    /// Devices whose name equals `target`, or whose handle starts with it.
    ///
    /// One lookup for both so `forget` can take either without the caller
    /// guessing which the operator meant, and so an ambiguous answer is
    /// visible rather than silently resolved.
    pub fn match_devices(&self, target: &str) -> Result<Vec<Device>, String> {
        let devices = self.load_devices()?;
        Ok(devices
            .into_iter()
            .filter(|d| d.name == target || d.handle().starts_with(target))
            .collect())
    }

    /// Remove exactly the device with this handle, returning how many remain,
    /// or `None` when no device had it.
    ///
    /// By handle and never by name: `enroll` accepts any name, so a
    /// replacement enrolled under the name it replaces leaves two devices
    /// answering to it, and the one an operator wants gone is whichever the
    /// other one is not. A name-matching removal takes both -- including the
    /// working one, at the exact moment the tool is reached for.
    ///
    /// Lives here rather than in the `forget` verb so it is reachable from
    /// tests that enrol through the real ceremony: a device's key is a
    /// webauthn credential, which is not something to hand-write into a
    /// fixture.
    ///
    /// The caller is responsible for making sure no daemon is running. This
    /// writes `devices.json` whole, and so does a running `serve`, from its
    /// own in-memory copy.
    pub fn forget_device(&self, handle: &str) -> Result<Option<usize>, String> {
        store::forget_device(self, handle, SystemTime::now())
    }

    pub fn save_devices(&self, devices: &[Device]) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(devices).map_err(|e| e.to_string())?;
        write_atomic_durable(&self.devices_path(), &json)
    }

    pub fn load_trusted(&self) -> Result<Vec<TrustRecord>, String> {
        let path = self.trusted_path();
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| format!("parsing {}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(format!("reading {}: {e}", path.display())),
        }
    }

    /// Written whole, atomically, mode 0600: what is trusted decides what an
    /// approval can apply, so only the daemon's user may read or change it.
    ///
    /// Takes no lock. Anything that changes the file while a daemon may be
    /// running must go through [`FileStorage::update_trusted`]; this is public only
    /// so tests can seed a state directory.
    pub fn save_trusted(&self, records: &[TrustRecord]) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(records).map_err(|e| e.to_string())?;
        write_atomic_private(&self.trusted_path(), &json)
    }

    /// Take the lock file `name`, waiting for whoever holds it. Closing the
    /// file releases it.
    fn locked(&self, name: &str) -> Result<File, String> {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let path = self.dir.join(name);
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|e| format!("opening {}: {e}", path.display()))?;
        lock.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("securing {}: {e}", path.display()))?;
        lock.lock()
            .map_err(|e| format!("locking {}: {e}", path.display()))?;
        Ok(lock)
    }

    /// Read-modify-write `trusted.json` under an exclusive advisory lock on
    /// `trusted.lock`, so the daemon and `shoephoned untrust` cannot lose
    /// each other's change. `f` gets the records on disk and returns the
    /// records to write, or `None` to leave the file alone, with a value to
    /// hand back. The lock is held until this returns.
    ///
    /// The flock is blocking, and the daemon calls this with its own mutex
    /// held. That is acceptable: the critical section is one small file read
    /// and write, and the only other party that takes the lock is the
    /// console `untrust` verb, which holds it for the same short time.
    pub fn update_trusted<T>(
        &self,
        f: impl FnOnce(Vec<TrustRecord>) -> (Option<Vec<TrustRecord>>, T),
    ) -> Result<T, String> {
        let _lock = self.locked("trusted.lock")?;
        let (write, out) = f(self.load_trusted()?);
        if let Some(records) = write {
            self.save_trusted(&records)?;
        }
        Ok(out)
    }

    /// Remove the trust record for `project`, returning it, or `None` when
    /// the project had none. Other projects' records are untouched. Safe
    /// while the daemon runs: it takes the same lock, and the daemon reads
    /// the file again on its next runner poll.
    ///
    /// A removal is written to the ledger as one `untrusted` line (`host` is
    /// the project, `id` the removed record's job). The console cannot push,
    /// so the phone learns of an untrust from the ledger view, not from a
    /// notification. The line is a single `write_all` on an `O_APPEND` file
    /// (see [`FileStorage::append_ledger`]), so it cannot interleave with a line
    /// the running daemon appends at the same moment. If that append fails
    /// the record is already gone and the error says so.
    pub fn untrust(&self, project: &str) -> Result<Option<TrustRecord>, String> {
        let removed = self.untrust_record(project)?;
        if let Some(record) = &removed {
            let entry = LedgerEntry {
                seq: None,
                at: unix(SystemTime::now()),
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
            self.append_ledger(&[entry]).map_err(|e| {
                format!(
                    "the trust record was removed but the ledger line could not be written: {e}"
                )
            })?;
        }
        Ok(removed)
    }

    fn untrust_record(&self, project: &str) -> Result<Option<TrustRecord>, String> {
        self.update_trusted(|records| {
            let Some(found) = records.iter().find(|r| r.project == project).cloned() else {
                return (None, None);
            };
            let kept: Vec<TrustRecord> = records
                .into_iter()
                .filter(|r| r.project != project)
                .collect();
            (Some(kept), Some(found))
        })
    }

    /// 32 random bytes in `seal.key`, mode 0600. It is written beside and
    /// linked into place, so that it is never half there, and only
    /// [`FileStorage::replace_seal_key`] replaces it.
    pub fn load_or_create_seal_key(&self) -> Result<[u8; 32], String> {
        let path = self.seal_key_path();
        let read = || match fs::read(&path) {
            Ok(bytes) => <[u8; 32]>::try_from(bytes)
                .map(Some)
                .map_err(|_| format!("{}: not 32 bytes", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("reading {}: {e}", path.display())),
        };
        if let Some(key) = read()? {
            return Ok(key);
        }
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        let beside = self.dir.join(format!("seal.key.{}", std::process::id()));
        write_atomic_private(&beside, &key)?;
        let linked = fs::hard_link(&beside, &path);
        let _ = fs::remove_file(&beside);
        match linked {
            Ok(()) => Ok(key),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                read()?.ok_or_else(|| format!("{}: gone", path.display()))
            }
            Err(e) => Err(format!("creating {}: {e}", path.display())),
        }
    }

    /// A new key in place of the old, so that nothing sealed before opens.
    pub fn replace_seal_key(&self) -> Result<[u8; 32], String> {
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        write_atomic_durable(&self.seal_key_path(), &key)?;
        Ok(key)
    }

    /// The queue, `Ok(Err(why))` if the file is there and cannot be parsed,
    /// and `Err` if it cannot be read at all.
    fn read_announcements(&self) -> Result<Result<Vec<Queued>, String>, String> {
        let path = self.announcements_path();
        match fs::read(&path) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)
                .map_err(|e| format!("parsing {}: {e}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Ok(Vec::new())),
            Err(e) => Err(format!("reading {}: {e}", path.display())),
        }
    }

    pub fn load_announcements(&self) -> Result<Vec<Queued>, String> {
        self.read_announcements()?
    }

    /// Change the queue under a lock of its own, which the console and the
    /// daemon both take, so that neither writes over what the other added.
    /// Where no lock can be had, as on a file system without locks, it goes
    /// on without one, as the daemon does without its own.
    /// `unparsable` says what to start from if the file cannot be parsed. A
    /// file that cannot be read is left alone: it may hold what was never
    /// sent.
    fn update_announcements(
        &self,
        unparsable: impl FnOnce(String) -> Result<Vec<Queued>, String>,
        f: impl FnOnce(&mut Vec<Queued>),
    ) -> Result<(), String> {
        let mut said = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        // A lock that is held is waited for, so an error is that there is
        // none to have.
        let _lock = self
            .locked("announcements.lock")
            .inspect_err(|e| {
                if !std::mem::replace(&mut *said, true) {
                    eprintln!("shoephoned: {e}; going on without the lock");
                }
            })
            .ok();
        let mut waiting = match self.read_announcements()? {
            Ok(waiting) => waiting,
            Err(why) => unparsable(why)?,
        };
        f(&mut waiting);
        let json = serde_json::to_vec(&waiting).map_err(|e| e.to_string())?;
        write_atomic_private(&self.announcements_path(), &json)
    }

    pub fn queue_announcement(&self, change: Announcement) -> Result<(), String> {
        let id = OsRng.next_u64();
        // What is new must get out, so a queue nobody can read is replaced.
        let replace = |why| {
            eprintln!("shoephoned: replacing the announcement queue: {why}");
            Ok(Vec::new())
        };
        self.update_announcements(replace, |waiting| waiting.push(Queued { id, change }))
    }

    pub fn drop_announcements(&self, ids: &[u64]) -> Result<(), String> {
        self.update_announcements(Err, |waiting| waiting.retain(|q| !ids.contains(&q.id)))
    }

    pub fn load_enroll_code(&self) -> Result<Option<EnrollCode>, String> {
        let path = self.enroll_path();
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|e| format!("parsing {}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("reading {}: {e}", path.display())),
        }
    }

    pub fn save_enroll_code(&self, code: &EnrollCode) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(code).map_err(|e| e.to_string())?;
        write_atomic(&self.enroll_path(), &json)
    }

    /// Remove the enrollment code. Only "already gone" is not an error: a
    /// code that cannot be removed would keep accepting guesses, so that
    /// failure has to reach the caller.
    pub fn clear_enroll_code(&self) -> Result<(), String> {
        let path = self.enroll_path();
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("removing {}: {e}", path.display())),
        }
    }

    /// Append entries and `fsync` before returning. The file is opened
    /// append-only for every write, which bounds a crash mid-batch to
    /// losing at most one line, but that alone says nothing about a clean
    /// process exit: without the `fsync`, a successful return here could
    /// still be sitting in the OS page cache when the machine loses power.
    /// `Daemon::audited` treats a failure here as a reason to fail closed,
    /// so "this call returned `Ok`" has to mean the bytes are actually on
    /// disk, not just handed to the kernel.
    pub fn append_ledger(&self, entries: &[LedgerEntry]) -> Result<(), String> {
        if entries.is_empty() {
            return Ok(());
        }
        let path = self.ledger_path();
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| format!("opening {}: {e}", path.display()))?;
        // One `write_all` for the whole batch: the file is `O_APPEND`, so the
        // kernel places the bytes at the end in one step and a concurrent
        // appender (the console's `untrust` while the daemon runs) cannot
        // land in the middle of a line.
        let mut buf = String::new();
        for e in entries {
            buf.push_str(&serde_json::to_string(e).map_err(|e| e.to_string())?);
            buf.push('\n');
        }
        f.write_all(buf.as_bytes())
            .map_err(|e| format!("writing {}: {e}", path.display()))?;
        f.sync_all()
            .map_err(|e| format!("syncing {}: {e}", path.display()))
    }

    /// Up to `limit` entries with `seq` (the entry's 1-based line number in
    /// the file) less than `before`, or every entry when `before` is
    /// `None`, returned oldest first. A client pages backward through
    /// history by calling with no parameters for the newest page, then
    /// repeating with `before` set to the smallest `seq` it received, until
    /// an empty page comes back; see `GET /api/ledger` in `api.rs`.
    ///
    /// Streams the file line by line rather than reading it whole, so
    /// memory stays bounded by `limit` no matter how large the ledger has
    /// grown. A line that fails to parse is skipped, with the line number
    /// logged, rather than failing the whole read: a line torn by a crash
    /// mid-write must not take the rest of the history down with it.
    pub fn read_ledger(
        &self,
        before: Option<u64>,
        limit: usize,
    ) -> Result<Vec<LedgerEntry>, String> {
        let path = self.ledger_path();
        let file = match fs::File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(format!("opening {}: {e}", path.display())),
        };
        let mut window: VecDeque<LedgerEntry> = VecDeque::new();
        for (i, line) in BufReader::new(file).lines().enumerate() {
            let seq = (i + 1) as u64;
            let line = line.map_err(|e| format!("reading {}: {e}", path.display()))?;
            if line.trim().is_empty() {
                continue;
            }
            if before.is_some_and(|before| seq >= before) {
                continue;
            }
            let mut entry: LedgerEntry = match serde_json::from_str(&line) {
                Ok(e) => e,
                Err(e) => {
                    eprintln!(
                        "shoephoned: ledger: skipping unparsable line {seq} in {}: {e}",
                        path.display()
                    );
                    continue;
                }
            };
            entry.seq = Some(seq);
            window.push_back(entry);
            if window.len() > limit {
                window.pop_front();
            }
        }
        Ok(window.into_iter().collect())
    }
}

impl Storage for FileStorage {
    /// A file that is not text is ignored like one that does not parse: a
    /// damaged file must not keep the daemon from starting.
    fn load_state(&self) -> Result<Option<String>, String> {
        let path = self.state_path();
        match fs::read(&path) {
            Ok(bytes) => match String::from_utf8(bytes) {
                Ok(text) => Ok(Some(text)),
                Err(e) => {
                    eprintln!(
                        "shoephoned: ignoring {}, starting with nothing open: {e}",
                        path.display()
                    );
                    Ok(None)
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("reading {}: {e}", path.display())),
        }
    }

    /// Written whole, atomically, mode 0600 and synced: the file says which
    /// windows are open, so only the daemon's user may read or change it.
    fn save_state(&self, json: &str) -> Result<(), String> {
        write_atomic_durable(&self.state_path(), json.as_bytes())
    }

    /// Remove the saved state, so the next start has nothing open. Absent
    /// already is success.
    fn clear_state(&self) -> Result<(), String> {
        let path = self.state_path();
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("removing {}: {e}", path.display())),
        }
    }

    fn append_ledger(&self, entries: &[LedgerEntry]) -> Result<(), String> {
        Self::append_ledger(self, entries)
    }

    fn read_ledger(&self, before: Option<u64>, limit: usize) -> Result<Vec<LedgerEntry>, String> {
        Self::read_ledger(self, before, limit)
    }

    fn ledger_facts(&self, ids: &BTreeSet<u64>) -> Result<LedgerFacts, String> {
        Self::ledger_facts(self, ids)
    }

    fn load_next_id(&self) -> Result<u64, String> {
        Self::load_next_id(self)
    }

    fn save_next_id(&self, next_id: u64) -> Result<(), String> {
        Self::save_next_id(self, next_id)
    }

    fn load_devices(&self) -> Result<Vec<Device>, String> {
        Self::load_devices(self)
    }

    fn save_devices(&self, devices: &[Device]) -> Result<(), String> {
        Self::save_devices(self, devices)
    }

    fn load_trusted(&self) -> Result<Vec<TrustRecord>, String> {
        Self::load_trusted(self)
    }

    fn save_trusted(&self, records: &[TrustRecord]) -> Result<(), String> {
        Self::save_trusted(self, records)
    }

    fn update_trusted(
        &self,
        f: &mut dyn FnMut(&mut Vec<TrustRecord>) -> Result<(), String>,
    ) -> Result<(), String> {
        Self::update_trusted(self, |records| {
            let mut next = records.clone();
            match f(&mut next) {
                Ok(()) if next != records => (Some(next), Ok(())),
                outcome => (None, outcome),
            }
        })?
    }

    /// `blobs/<name>`, mode 0600 in a directory of mode 0700, written whole
    /// and synced like the state: a blob can hold what a job was given.
    fn save_blob(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let path = self.blob_path(name)?;
        let dir = self.blobs_dir();
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .and_then(|()| fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)))
            .map_err(|e| format!("creating {}: {e}", dir.display()))?;
        write_atomic_private(&path, bytes)
    }

    fn load_blob(&self, name: &str) -> Result<Option<Vec<u8>>, String> {
        let path = self.blob_path(name)?;
        match fs::read(&path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("reading {}: {e}", path.display())),
        }
    }

    fn remove_blob(&self, name: &str) -> Result<(), String> {
        let path = self.blob_path(name)?;
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("removing {}: {e}", path.display())),
        }
    }

    /// Also removes the temp file of a write that never finished, which no
    /// name would ever lead to again.
    fn blob_names(&self) -> Result<Vec<String>, String> {
        let dir = self.blobs_dir();
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(format!("reading {}: {e}", dir.display())),
        };
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| format!("reading {}: {e}", dir.display()))?;
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if blob_name(&name).is_ok() {
                names.push(name);
            } else if name.contains(".tmp.") {
                fs::remove_file(entry.path())
                    .map_err(|e| format!("removing {}: {e}", entry.path().display()))?;
            }
        }
        Ok(names)
    }

    fn load_or_create_seal_key(&self) -> Result<[u8; 32], String> {
        self.load_or_create_seal_key()
    }

    fn replace_seal_key(&self) -> Result<[u8; 32], String> {
        self.replace_seal_key()
    }

    fn queue_announcement(&self, announcement: Announcement) -> Result<(), String> {
        self.queue_announcement(announcement)
    }

    fn load_announcements(&self) -> Result<Vec<Queued>, String> {
        self.load_announcements()
    }

    fn drop_announcements(&self, ids: &[u64]) -> Result<(), String> {
        self.drop_announcements(ids)
    }

    fn load_enroll_code(&self) -> Result<Option<EnrollCode>, String> {
        Self::load_enroll_code(self)
    }

    fn save_enroll_code(&self, code: &EnrollCode) -> Result<(), String> {
        Self::save_enroll_code(self, code)
    }

    fn clear_enroll_code(&self) -> Result<(), String> {
        Self::clear_enroll_code(self)
    }

    /// Files have no transaction: each write stands as it is made, in the
    /// order the daemon makes them.
    fn atomic(&self, f: &mut dyn FnMut() -> Result<(), String>) -> Result<(), String> {
        f()
    }
}

/// Whether `rest` of a temp file's name is the process id that ends it.
fn is_pid(rest: &str) -> bool {
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
}

/// Remove the files in `dir` that `leftover` names; a missing `dir` has none.
fn remove_files(dir: &Path, leftover: impl Fn(&str) -> bool) -> Result<(), String> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("reading {}: {e}", dir.display())),
    };
    for entry in entries {
        let entry = entry.map_err(|e| format!("reading {}: {e}", dir.display()))?;
        if leftover(&entry.file_name().to_string_lossy()) {
            fs::remove_file(entry.path())
                .map_err(|e| format!("removing {}: {e}", entry.path().display()))?;
        }
    }
    Ok(())
}

/// Write through a per-process temp name and rename into place. Callers
/// serialize writes to one path under the daemon lock; the pid in the temp
/// name keeps two daemons on one state dir from clobbering each other's
/// half-written file.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, bytes).map_err(|e| format!("writing {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| format!("renaming into {}: {e}", path.display()))
}

/// [`write_atomic`] with the temp file created 0600, so the final file never
/// exists with wider permissions, and removed again if the write fails. After
/// an error the old file is still the one in place.
fn write_atomic_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let write = || -> std::io::Result<()> {
        // A stale temp file may have been left with wider permissions; never
        // write through it.
        match fs::remove_file(&tmp) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()
    };
    write()
        .map_err(|e| format!("writing {}: {e}", tmp.display()))
        .and_then(|()| {
            fs::rename(&tmp, path).map_err(|e| format!("renaming into {}: {e}", path.display()))
        })
        .inspect_err(|_| {
            // There may be nothing to remove, and the error to report is
            // the write's.
            let _ = fs::remove_file(&tmp);
        })
}

/// [`write_atomic_private`], and then sync the directory, so that a power cut
/// cannot bring the old file back. An error can mean that the new file is in
/// place but may not stay, so a caller must not take one as nothing changed:
/// the state's removes the file after any error, and the device list's says
/// that it is uncertain.
fn write_atomic_durable(path: &Path, bytes: &[u8]) -> Result<(), String> {
    write_atomic_private(path, bytes)?;
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("syncing {}: {e}", dir.display()))
}

#[cfg(test)]
mod tests {
    use super::FileStorage as Store;
    use super::*;
    use crate::grant::Event;
    use crate::store::sha256_hex;
    use std::time::{Duration, UNIX_EPOCH};

    fn tmp(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("shoephone-store-{}-{name}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn ledger_appends_and_reads_back_the_tail() {
        let dir = tmp("ledger");
        let store = Store::new(&dir);
        assert!(store.read_ledger(None, 10).unwrap().is_empty());
        let t0 = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let events = [
            Event::Requested {
                id: 1,
                host: "web01".into(),
                reason: "deploy".into(),
                context: None,
                at: t0,
            },
            Event::Approved {
                id: 1,
                host: "web01".into(),
                ends_at: t0 + Duration::from_secs(3600),
                at: t0,
            },
            Event::Issued {
                id: 1,
                serial: 2,
                host: "web01".into(),
                valid_before: t0 + Duration::from_secs(900),
                at: t0,
            },
        ];
        let entries: Vec<LedgerEntry> = events.iter().map(LedgerEntry::from).collect();
        store.append_ledger(&entries).unwrap();
        let tail = store.read_ledger(None, 2).unwrap();
        assert_eq!(tail.len(), 2);
        assert_eq!(tail[0].kind, "approved");
        assert_eq!(tail[0].seq, Some(2), "seq is the 1-based line number");
        assert_eq!(tail[0].until, Some(1_800_003_600));
        assert_eq!(tail[1].serial, Some(2));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn read_ledger_pages_backward_and_skips_a_garbage_line() {
        let dir = tmp("ledger-paging");
        let store = Store::new(&dir);
        let t0 = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let entries: Vec<LedgerEntry> = (1..=7u64)
            .map(|id| {
                LedgerEntry::from(&Event::Requested {
                    id,
                    host: "web01".into(),
                    reason: format!("entry {id}"),
                    context: None,
                    at: t0 + Duration::from_secs(id),
                })
            })
            .collect();
        store.append_ledger(&entries).unwrap();

        let seqs = |v: &[LedgerEntry]| -> Vec<u64> { v.iter().map(|e| e.seq.unwrap()).collect() };

        assert_eq!(seqs(&store.read_ledger(None, 3).unwrap()), [5, 6, 7]);
        assert_eq!(seqs(&store.read_ledger(Some(5), 3).unwrap()), [2, 3, 4]);
        assert_eq!(seqs(&store.read_ledger(Some(2), 3).unwrap()), [1]);
        assert!(store.read_ledger(Some(1), 3).unwrap().is_empty());

        // Corrupt line 4 in place, keeping every other line (and so every
        // other line's seq) exactly where it was.
        let path = dir.join("ledger.jsonl");
        let text = fs::read_to_string(&path).unwrap();
        let mut lines: Vec<&str> = text.lines().collect();
        lines[3] = "{ not json";
        fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();

        let all = store.read_ledger(None, 10).unwrap();
        assert_eq!(
            seqs(&all),
            [1, 2, 3, 5, 6, 7],
            "the garbage line is skipped, not fatal, and does not renumber its neighbors"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_upgrade_resumes_the_count_past_the_ledger_it_inherited() {
        // install.sh preserves /var/lib/shoephone, so a daemon that predates
        // the next_id file leaves its ledger behind. Starting over at 1 would
        // reissue ids the ledger already names.
        let dir = tmp("next-id-upgrade");
        let store = Store::new(&dir);
        let t0 = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let entries: Vec<LedgerEntry> = (1..=6u64)
            .map(|id| {
                LedgerEntry::from(&Event::Requested {
                    id,
                    host: "web01".into(),
                    reason: format!("entry {id}"),
                    context: None,
                    at: t0 + Duration::from_secs(id),
                })
            })
            .collect();
        store.append_ledger(&entries).unwrap();
        assert!(
            !dir.join("next_id").exists(),
            "the upgrade case: no counter"
        );

        assert_eq!(
            store.load_next_id().unwrap(),
            7,
            "one past the highest id the inherited ledger names"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_ledger_older_than_ids_does_not_shift_the_count() {
        // `id` was added after the ledger existed, so the oldest lines carry
        // null. Those are not a gap to be filled.
        let dir = tmp("next-id-idless");
        let store = Store::new(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("ledger.jsonl"),
            "{\"kind\":\"requested\",\"host\":\"web01\",\"at\":1800000000}\n",
        )
        .unwrap();
        assert_eq!(store.load_next_id().unwrap(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_unreadable_ledger_refuses_to_answer_rather_than_guessing_one() {
        // Answering 1 here would silently resume the id reuse this exists to
        // stop, so the read fails closed and the daemon does not start.
        let dir = tmp("next-id-unreadable");
        fs::create_dir_all(dir.join("ledger.jsonl")).unwrap();
        let store = Store::new(&dir);
        let err = store.load_next_id().unwrap_err();
        assert!(err.contains("ledger.jsonl"), "names the file: {err}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn next_id_round_trips_and_defaults_to_one() {
        let dir = tmp("next-id");
        let store = Store::new(&dir);
        assert_eq!(
            store.load_next_id().unwrap(),
            1,
            "absent file defaults to 1"
        );
        store.save_next_id(42).unwrap();
        assert_eq!(store.load_next_id().unwrap(), 42);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn enroll_code_round_trips_and_clears() {
        let dir = tmp("enroll");
        let store = Store::new(&dir);
        assert!(store.load_enroll_code().unwrap().is_none());
        let code = EnrollCode {
            sha256: sha256_hex("ABCD-EFGH"),
            device_name: "phone".into(),
            expires_at: 1_800_000_600,
            failures: 0,
        };
        store.save_enroll_code(&code).unwrap();
        assert_eq!(
            store.load_enroll_code().unwrap().unwrap().sha256,
            code.sha256
        );
        store.clear_enroll_code().unwrap();
        assert!(store.load_enroll_code().unwrap().is_none());
        assert!(store.load_devices().unwrap().is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn trusted_round_trips() {
        let dir = tmp("trusted-rt");
        let store = Store::new(&dir);
        assert!(store.load_trusted().unwrap().is_empty());
        let records = vec![
            record("web", &"a".repeat(64)),
            record("db", &"b".repeat(64)),
        ];
        store.save_trusted(&records).unwrap();
        assert_eq!(store.load_trusted().unwrap(), records);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn trusted_file_is_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmp("trusted-mode");
        let store = Store::new(&dir);
        store.save_trusted(&[record("web", "d")]).unwrap();
        store.save_trusted(&[record("web", "e")]).unwrap();
        let mode = fs::metadata(dir.join("trusted.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn stale_temp_file_is_replaced_not_reused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmp("trusted-stale-tmp");
        let store = Store::new(&dir);
        let stale = dir.join(format!("trusted.tmp.{}", std::process::id()));
        fs::write(&stale, "old").unwrap();
        fs::set_permissions(&stale, fs::Permissions::from_mode(0o644)).unwrap();
        store.save_trusted(&[record("web", "d")]).unwrap();
        let mode = fs::metadata(dir.join("trusted.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(!stale.exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn symlinked_lock_file_is_refused_and_a_loose_one_tightened() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmp("trusted-lock-link");
        let store = Store::new(&dir);
        let lock = dir.join("trusted.lock");
        fs::write(&lock, "").unwrap();
        fs::set_permissions(&lock, fs::Permissions::from_mode(0o666)).unwrap();
        store.update_trusted(|_| (None, ())).unwrap();
        assert_eq!(
            fs::metadata(&lock).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_file(&lock).unwrap();
        std::os::unix::fs::symlink(dir.join("elsewhere"), &lock).unwrap();
        assert!(store.update_trusted(|_| (None, ())).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn concurrent_updates_to_trusted_do_not_lose_either() {
        let dir = tmp("trusted-race");
        let store = Store::new(&dir);
        store
            .save_trusted(&[record("web", "dw"), record("db", "dd")])
            .unwrap();
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let store = Store::new(&dir);
                std::thread::spawn(move || {
                    for n in 0..20 {
                        let name = format!("p{i}-{n}");
                        store
                            .update_trusted(|mut records| {
                                std::thread::sleep(Duration::from_millis(1));
                                records.push(record(&name, "x"));
                                (Some(records), ())
                            })
                            .unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(store.load_trusted().unwrap().len(), 2 + 8 * 20);
    }

    #[test]
    fn untrust_removes_only_that_project() {
        let dir = tmp("untrust");
        let store = Store::new(&dir);
        store
            .save_trusted(&[record("web", "dw"), record("db", "dd")])
            .unwrap();
        let gone = store.untrust("web").unwrap().unwrap();
        assert_eq!(gone.digest, "dw");
        assert_eq!(store.load_trusted().unwrap(), vec![record("db", "dd")]);
        assert_eq!(store.untrust("web").unwrap(), None);
        assert_eq!(store.load_trusted().unwrap().len(), 1);
        let ledger = store.read_ledger(None, 10).unwrap();
        assert_eq!(ledger.len(), 1, "only the real removal is ledgered");
        assert_eq!(ledger[0].kind, "untrusted");
        assert_eq!(ledger[0].host, "web");
        assert_eq!(ledger[0].id, Some(gone.job));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn blob_files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmp("blob-mode");
        let store = Store::new(&dir);
        store.save_blob("display-1", b"x").unwrap();
        let mode = |p: PathBuf| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(dir.join("blobs")), 0o700);
        assert_eq!(mode(dir.join("blobs/display-1")), 0o600);
        fs::remove_dir_all(&dir).unwrap();
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_failed_write_leaves_no_temp_file() {
        let dir = tmp("write-fails");
        let store = Store::new(&dir);
        // A directory in the way makes the rename fail, after the write.
        fs::create_dir_all(dir.join("state.json/in-the-way")).unwrap();
        fs::create_dir_all(dir.join("blobs/display-1/in-the-way")).unwrap();
        assert!(store.save_state("{}").is_err());
        assert!(store.save_blob("display-1", b"x").is_err());
        assert_eq!(names(&dir), ["blobs", "state.json"]);
        assert_eq!(names(&dir.join("blobs")), ["display-1"]);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A directory that can be written but not read cannot be opened to be
    /// synced, which shows that a write which could not sync it says so.
    #[test]
    fn a_write_whose_directory_cannot_be_synced_fails() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmp("dir-sync");
        let store = Store::new(&dir);
        let mode = |m| fs::set_permissions(&dir, fs::Permissions::from_mode(m)).unwrap();
        mode(0o300);
        // Root can open it whatever the mode says.
        let root = File::open(&dir).is_ok();
        let saved = store.save_state("{}");
        // Its caller takes an error to mean the old file is still there.
        store.save_trusted(&[]).unwrap();
        mode(0o700);
        if !root {
            let e = saved.unwrap_err();
            assert!(e.contains("syncing"), "{e}");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn leftover_temp_files_of_state_and_blobs_are_removed() {
        let dir = tmp("temp-files");
        let store = Store::new(&dir);
        store.save_state("{}").unwrap();
        store.save_blob("display-1", b"x").unwrap();
        fs::write(dir.join("state.tmp.123"), "half").unwrap();
        fs::write(dir.join("blobs/archive-2.tmp.123"), "half").unwrap();
        fs::write(dir.join("trusted.tmp.123"), "another writer's").unwrap();
        store.remove_temp_files().unwrap();
        assert_eq!(names(&dir), ["blobs", "state.json", "trusted.tmp.123"]);
        assert_eq!(names(&dir.join("blobs")), ["display-1"]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_state_directory_is_locked_once() {
        let dir = tmp("lock");
        let store = Store::new(&dir);
        let held = store.lock().unwrap();
        assert!(matches!(store.lock(), Err(LockError::Held)));
        drop(held);
        store.lock().unwrap();
        let mode = fs::metadata(dir.join("lock")).unwrap().permissions();
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&mode) & 0o777,
            0o600
        );
        fs::remove_dir_all(&dir).unwrap();
        assert!(matches!(store.lock(), Err(LockError::Unavailable(_))));
        assert!(!dir.exists(), "a missing state directory is not made");
    }

    fn record(project: &str, digest: &str) -> TrustRecord {
        TrustRecord {
            project: project.into(),
            digest: digest.into(),
            schema: "s".repeat(64),
            job: 3,
            at: 1_800_000_000,
        }
    }
}
