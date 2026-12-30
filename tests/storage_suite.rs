// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! What every [`Storage`] must do, run against the files of a normal program
//! and against a storage in memory, plus the check that the files an earlier
//! release wrote still load.

mod common;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex};

use shoephone::ca::{UserCa, UserCaFiles as _};
use shoephone::file_storage::FileStorage;
use shoephone::grant::LedgerFacts;
use shoephone::host::{Duration, Host, Instant, Secrets, SystemTime, UNIX_EPOCH};
use shoephone::native::NativeHost;
use shoephone::notify::PushRequest;
use shoephone::server::Daemon;
use shoephone::storage::{Storage, blob_name};
use shoephone::store::{
    Announcement, Device, EnrollCode, LedgerEntry, Queued, TrustRecord, sha256_hex,
};

mod storage_suite {
    use super::*;

    pub fn run(make: impl Fn() -> Box<dyn Storage>) {
        ledger_pages_backward(make());
        facts_cover_only_the_asked_ids(make());
        a_failed_update_leaves_trusted_unchanged(make());
        a_kill_with_a_failing_disk_still_closes_the_window(make());
        a_blob_of_16_mib_round_trips(make());
        a_blob_name_with_a_slash_is_refused(make());
        the_seal_key_is_made_once(make());
        announcements_wait_until_they_are_dropped(make());
    }

    fn the_seal_key_is_made_once(storage: Box<dyn Storage>) {
        let key = storage.load_or_create_seal_key().unwrap();
        assert_eq!(storage.load_or_create_seal_key().unwrap(), key);
        assert_ne!(key, [0; 32]);
    }

    fn announcements_wait_until_they_are_dropped(storage: Box<dyn Storage>) {
        use Announcement::{DeviceAdded, DeviceRemoved};
        let changes = || {
            let waiting = storage.load_announcements().unwrap();
            waiting.iter().map(|q| q.change).collect::<Vec<_>>()
        };
        assert_eq!(changes(), []);
        storage.queue_announcement(DeviceRemoved).unwrap();
        let sent: Vec<u64> = vec![storage.load_announcements().unwrap()[0].id];
        // Queued while the first was being sent.
        storage.queue_announcement(DeviceAdded).unwrap();
        assert_eq!(changes(), [DeviceRemoved, DeviceAdded]);
        // Twice, as two senders of the same one would.
        storage.drop_announcements(&sent).unwrap();
        storage.drop_announcements(&sent).unwrap();
        assert_eq!(changes(), [DeviceAdded]);
    }

    fn a_blob_of_16_mib_round_trips(storage: Box<dyn Storage>) {
        let bytes: Vec<u8> = (0..16 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
        assert_eq!(storage.load_blob("archive-7").unwrap(), None);
        storage.save_blob("archive-7", &bytes).unwrap();
        storage.save_blob("display-7", b"short").unwrap();
        assert!(storage.load_blob("archive-7").unwrap() == Some(bytes));
        storage.save_blob("display-7", b"replaced").unwrap();
        assert_eq!(
            storage.load_blob("display-7").unwrap().as_deref(),
            Some(&b"replaced"[..])
        );
        let mut names = storage.blob_names().unwrap();
        names.sort();
        assert_eq!(names, ["archive-7", "display-7"]);
        storage.remove_blob("archive-7").unwrap();
        storage.remove_blob("archive-7").unwrap();
        assert_eq!(storage.load_blob("archive-7").unwrap(), None);
        assert_eq!(storage.blob_names().unwrap(), ["display-7"]);
    }

    fn a_blob_name_with_a_slash_is_refused(storage: Box<dyn Storage>) {
        for name in ["a/b", "../state", "/etc", "..", "", "a.b"] {
            assert!(storage.save_blob(name, b"x").is_err(), "{name:?}");
            assert!(storage.load_blob(name).is_err(), "{name:?}");
            assert!(storage.remove_blob(name).is_err(), "{name:?}");
        }
        assert!(storage.blob_names().unwrap().is_empty());
    }

    fn line(kind: &str, id: u64) -> LedgerEntry {
        LedgerEntry {
            seq: None,
            at: 1_800_000_000 + id,
            kind: kind.into(),
            host: "web01".into(),
            id: Some(id),
            serial: None,
            until: None,
            reason: None,
            context: None,
            category: None,
            caller: None,
        }
    }

    fn ledger_pages_backward(storage: Box<dyn Storage>) {
        assert!(storage.read_ledger(None, 2).unwrap().is_empty());
        let lines: Vec<LedgerEntry> = (1..=5).map(|id| line("requested", id)).collect();
        storage.append_ledger(&lines).unwrap();
        let seqs = |before| -> Vec<u64> {
            let page = storage.read_ledger(before, 2).unwrap();
            page.iter().map(|e| e.seq.unwrap()).collect()
        };
        assert_eq!(seqs(None), [4, 5]);
        assert_eq!(seqs(Some(4)), [2, 3]);
        assert_eq!(seqs(Some(2)), [1]);
        assert!(seqs(Some(1)).is_empty());
    }

    fn facts_cover_only_the_asked_ids(storage: Box<dyn Storage>) {
        let kinds = ["requested", "approved", "declined", "timed_out", "killed"];
        let lines: Vec<LedgerEntry> = kinds
            .iter()
            .flat_map(|kind| [line(kind, 1), line(kind, 2)])
            .collect();
        storage.append_ledger(&lines).unwrap();
        let only_one = BTreeSet::from([1]);
        assert_eq!(
            storage.ledger_facts(&BTreeSet::from([1, 7])).unwrap(),
            LedgerFacts {
                requested: only_one.clone(),
                approved: only_one.clone(),
                ended: only_one.clone(),
                killed: only_one,
                ..LedgerFacts::default()
            }
        );
        assert_eq!(
            storage.ledger_facts(&BTreeSet::new()).unwrap(),
            LedgerFacts::default()
        );
    }

    fn a_failed_update_leaves_trusted_unchanged(storage: Box<dyn Storage>) {
        let record = TrustRecord {
            project: "net".into(),
            digest: "a".repeat(64),
            schema: "b".repeat(64),
            job: 3,
            at: 1_800_000_000,
        };
        storage
            .update_trusted(&mut |records| {
                records.push(record.clone());
                Ok(())
            })
            .unwrap();
        let err = storage
            .update_trusted(&mut |records| {
                records.clear();
                Err("no".into())
            })
            .unwrap_err();
        assert_eq!(err, "no");
        assert_eq!(storage.load_trusted().unwrap(), [record]);
    }

    /// The files' rule: a kill takes effect in memory whatever the disk does.
    fn a_kill_with_a_failing_disk_still_closes_the_window(storage: Box<dyn Storage>) {
        let dir = common::scratch("storage-kill");
        let ca_key = dir.join("user_ca");
        let ca = UserCa::generate("test CA").unwrap();
        ca.write_openssh_file(&ca_key).unwrap();
        let config = common::test_config(&dir, &ca_key, None, &[], &[]);
        let secrets = Secrets {
            ca_key: std::fs::read_to_string(&ca_key).unwrap(),
            apns_key: None,
        };
        let failing = Failing::default();
        let storage = Box::new(Faulty {
            inner: storage,
            failing: failing.clone(),
        });
        let host = Arc::new(NativeHost::new(&config).unwrap());
        let daemon = Arc::new(Daemon::new(config, secrets, storage, host).unwrap());

        let runtime = tokio::runtime::Runtime::new().unwrap();
        let base = runtime.block_on(serve(daemon));
        let session = ca.public_key_line().unwrap();
        let session = session.trim();

        let (http, filed) = post(
            &base,
            "/api/request",
            serde_json::json!({
                "host": "web01",
                "public_key": session,
                "requester": "laptop",
                "reason": "deploy",
            }),
        );
        assert_eq!(http, 200, "{filed}");
        let (http, done) = post(
            &base,
            "/api/test/approve",
            serde_json::json!({ "id": filed["id"] }),
        );
        assert_eq!(http, 200, "{done}");
        assert_eq!(windows(&base), 1);

        for op in ["append_ledger", "save_state", "clear_state"] {
            failing.fail_next(op);
        }
        let (http, killed) = post(&base, "/api/kill", serde_json::json!({ "host": "web01" }));
        assert_eq!(http, 200, "{killed}");
        assert!(
            failing.all_taken(),
            "each of the three writes was tried and failed"
        );
        assert_eq!(windows(&base), 0);
        let (http, refused) = post(
            &base,
            "/api/issue",
            serde_json::json!({ "host": "web01", "public_key": session }),
        );
        assert_ne!(http, 200, "{refused}");
    }

    async fn serve(daemon: Arc<Daemon>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = daemon.router();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into()
}

fn post(base: &str, path: &str, body: serde_json::Value) -> (u16, serde_json::Value) {
    let resp = agent()
        .post(format!("{base}{path}"))
        .send_json(body)
        .unwrap();
    let http = resp.status().as_u16();
    (http, resp.into_body().read_json().unwrap_or_default())
}

fn get(base: &str, path: &str) -> serde_json::Value {
    let resp = agent().get(format!("{base}{path}")).call().unwrap();
    resp.into_body().read_json().unwrap()
}

fn windows(base: &str) -> usize {
    get(base, "/api/status")["windows"]
        .as_array()
        .unwrap()
        .len()
}

/// Which operations are to fail the next time they are asked, and how many
/// times each.
#[derive(Clone, Default)]
struct Failing(Arc<Mutex<BTreeMap<&'static str, usize>>>, Arc<Mutex<Stop>>);

/// A process that stops at one write: that one and every later one is lost.
#[derive(Default)]
struct Stop {
    at: Option<&'static str>,
    stopped: bool,
}

impl Failing {
    fn fail_next(&self, op: &'static str) {
        *self.0.lock().unwrap().entry(op).or_default() += 1;
    }

    fn stop_at(&self, op: &'static str) {
        self.1.lock().unwrap().at = Some(op);
    }

    fn take(&self, op: &'static str) -> Result<(), String> {
        let mut stop = self.1.lock().unwrap();
        stop.stopped |= stop.at == Some(op);
        if stop.stopped {
            return Err(format!("{op}: stopped"));
        }
        let mut pending = self.0.lock().unwrap();
        if let Some(left) = pending.get_mut(op) {
            *left -= 1;
            if *left == 0 {
                pending.remove(op);
            }
            return Err(format!("{op}: injected failure"));
        }
        Ok(())
    }

    fn all_taken(&self) -> bool {
        self.0.lock().unwrap().is_empty()
    }

    fn pending(&self) -> Vec<&'static str> {
        self.0.lock().unwrap().keys().copied().collect()
    }
}

/// A daemon over files in `dir` whose writes can be made to fail, with one
/// project, `net`. `before` sets up the failures of the start itself.
fn faulty_daemon(
    dir: &Path,
    before: &[&'static str],
) -> (tokio::runtime::Runtime, String, Failing) {
    let ca_key = dir.join("user_ca");
    UserCa::generate("test CA")
        .unwrap()
        .write_openssh_file(&ca_key)
        .unwrap();
    let key = common::runner_key();
    let config = common::test_config(dir, &ca_key, None, &[("net", "r1")], &[("r1", &key)]);
    let secrets = Secrets {
        ca_key: std::fs::read_to_string(&ca_key).unwrap(),
        apns_key: None,
    };
    let failing = Failing::default();
    for op in before {
        failing.fail_next(op);
    }
    let storage = Box::new(Faulty {
        inner: Box::new(FileStorage::new(dir)),
        failing: failing.clone(),
    });
    let host = Arc::new(NativeHost::new(&config).unwrap());
    let daemon = Arc::new(Daemon::new(config, secrets, storage, host).unwrap());
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let listener = runtime
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = daemon.router();
    runtime.spawn(async move { axum::serve(listener, app).await.unwrap() });
    (runtime, base, failing)
}

/// `b"archive"` in base64.
const ARCHIVE_BASE64: &str = "YXJjaGl2ZQ==";

/// A trust with a blank reason is refused before its archive is written.
#[test]
fn a_refused_trust_writes_no_archive() {
    let dir = common::scratch("storage-refused-trust");
    let (_runtime, base, failing) = faulty_daemon(&dir, &[]);
    failing.fail_next("save_blob");
    failing.fail_next("remove_blob");
    let body = serde_json::json!({ "project": "net", "archive": ARCHIVE_BASE64, "reason": "  " });
    let (http, refused) = post(&base, "/api/trust", body);
    assert_eq!(http, 400, "{refused}");
    assert_eq!(failing.pending(), ["remove_blob", "save_blob"]);
    assert!(!dir.join("blobs").exists());
}

/// A blob left behind by a stop, and not yet removed, has the name the next
/// job's archive gets. Writing that archive takes it off the list to remove.
#[test]
fn a_blob_written_again_is_not_removed_as_a_dead_one() {
    let dir = common::scratch("storage-live-blob");
    FileStorage::new(&dir)
        .save_blob("archive-1", b"left behind")
        .unwrap();
    // The start and the check before the archive is decoded each try the
    // removal.
    let (_runtime, base, failing) = faulty_daemon(&dir, &["remove_blob", "remove_blob"]);
    let body =
        serde_json::json!({ "project": "net", "archive": ARCHIVE_BASE64, "reason": "deploy" });
    let (http, filed) = post(&base, "/api/trust", body);
    assert_eq!(
        (http, &filed["id"]),
        (200, &serde_json::json!(1)),
        "{filed}"
    );
    assert!(failing.all_taken(), "both removals were tried");
    assert_eq!(
        FileStorage::new(&dir)
            .load_blob("archive-1")
            .unwrap()
            .as_deref(),
        Some(&b"archive"[..])
    );
}

/// A storage whose writes can be made to fail.
struct Faulty {
    inner: Box<dyn Storage>,
    failing: Failing,
}

impl Storage for Faulty {
    fn load_state(&self) -> Result<Option<String>, String> {
        self.inner.load_state()
    }
    fn save_state(&self, json: &str) -> Result<(), String> {
        self.failing.take("save_state")?;
        self.inner.save_state(json)
    }
    fn clear_state(&self) -> Result<(), String> {
        self.failing.take("clear_state")?;
        self.inner.clear_state()
    }
    fn append_ledger(&self, entries: &[LedgerEntry]) -> Result<(), String> {
        self.failing.take("append_ledger")?;
        self.inner.append_ledger(entries)
    }
    fn read_ledger(&self, before: Option<u64>, limit: usize) -> Result<Vec<LedgerEntry>, String> {
        self.inner.read_ledger(before, limit)
    }
    fn ledger_facts(&self, ids: &BTreeSet<u64>) -> Result<LedgerFacts, String> {
        self.inner.ledger_facts(ids)
    }
    fn load_next_id(&self) -> Result<u64, String> {
        self.inner.load_next_id()
    }
    fn save_next_id(&self, next_id: u64) -> Result<(), String> {
        self.failing.take("save_next_id")?;
        self.inner.save_next_id(next_id)
    }
    fn load_devices(&self) -> Result<Vec<Device>, String> {
        self.inner.load_devices()
    }
    fn save_devices(&self, devices: &[Device]) -> Result<(), String> {
        self.failing.take("save_devices")?;
        self.inner.save_devices(devices)?;
        // A write that lands and reports failure, on a disk that then takes
        // no other.
        if self.failing.take("save_devices_landed").is_err() {
            self.failing.fail_next("save_devices");
            return Err("save_devices: injected failure after writing".into());
        }
        Ok(())
    }
    fn load_trusted(&self) -> Result<Vec<TrustRecord>, String> {
        self.inner.load_trusted()
    }
    fn save_trusted(&self, records: &[TrustRecord]) -> Result<(), String> {
        self.failing.take("save_trusted")?;
        self.inner.save_trusted(records)
    }
    fn update_trusted(
        &self,
        f: &mut dyn FnMut(&mut Vec<TrustRecord>) -> Result<(), String>,
    ) -> Result<(), String> {
        self.failing.take("update_trusted")?;
        self.inner.update_trusted(f)
    }
    fn save_blob(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        self.failing.take("save_blob")?;
        self.inner.save_blob(name, bytes)
    }
    fn load_blob(&self, name: &str) -> Result<Option<Vec<u8>>, String> {
        self.inner.load_blob(name)
    }
    fn remove_blob(&self, name: &str) -> Result<(), String> {
        self.failing.take("remove_blob")?;
        self.inner.remove_blob(name)
    }
    fn blob_names(&self) -> Result<Vec<String>, String> {
        self.inner.blob_names()
    }
    fn load_enroll_code(&self) -> Result<Option<EnrollCode>, String> {
        self.inner.load_enroll_code()
    }
    fn save_enroll_code(&self, code: &EnrollCode) -> Result<(), String> {
        self.failing.take("save_enroll_code")?;
        self.inner.save_enroll_code(code)
    }
    fn clear_enroll_code(&self) -> Result<(), String> {
        self.failing.take("clear_enroll_code")?;
        self.inner.clear_enroll_code()
    }
    fn load_or_create_seal_key(&self) -> Result<[u8; 32], String> {
        self.inner.load_or_create_seal_key()
    }
    fn replace_seal_key(&self) -> Result<[u8; 32], String> {
        self.inner.replace_seal_key()
    }
    fn queue_announcement(&self, announcement: Announcement) -> Result<(), String> {
        self.failing.take("queue_announcement")?;
        self.inner.queue_announcement(announcement)
    }
    fn load_announcements(&self) -> Result<Vec<Queued>, String> {
        self.inner.load_announcements()
    }
    fn drop_announcements(&self, ids: &[u64]) -> Result<(), String> {
        self.failing.take("drop_announcements")?;
        self.inner.drop_announcements(ids)
    }
    fn atomic(&self, f: &mut dyn FnMut() -> Result<(), String>) -> Result<(), String> {
        self.inner.atomic(f)
    }
}

/// A storage that keeps everything in memory.
#[derive(Default)]
struct Memory(Mutex<Kept>);

#[derive(Default)]
struct Kept {
    state: Option<String>,
    ledger: Vec<LedgerEntry>,
    next_id: Option<u64>,
    devices: Vec<Device>,
    trusted: Vec<TrustRecord>,
    code: Option<EnrollCode>,
    blobs: BTreeMap<String, Vec<u8>>,
    seal_key: Option<[u8; 32]>,
    announcements: Vec<Queued>,
    queued: u64,
}

impl Memory {
    fn kept(&self) -> std::sync::MutexGuard<'_, Kept> {
        self.0.lock().unwrap()
    }
}

impl Storage for Memory {
    fn load_state(&self) -> Result<Option<String>, String> {
        Ok(self.kept().state.clone())
    }
    fn save_state(&self, json: &str) -> Result<(), String> {
        self.kept().state = Some(json.to_owned());
        Ok(())
    }
    fn clear_state(&self) -> Result<(), String> {
        self.kept().state = None;
        Ok(())
    }
    fn append_ledger(&self, entries: &[LedgerEntry]) -> Result<(), String> {
        self.kept().ledger.extend_from_slice(entries);
        Ok(())
    }
    fn read_ledger(&self, before: Option<u64>, limit: usize) -> Result<Vec<LedgerEntry>, String> {
        let mut page = VecDeque::new();
        for (seq, entry) in (1..).zip(&self.kept().ledger) {
            if before.is_some_and(|before| seq >= before) {
                break;
            }
            let mut entry = entry.clone();
            entry.seq = Some(seq);
            page.push_back(entry);
            if page.len() > limit {
                page.pop_front();
            }
        }
        Ok(page.into())
    }
    fn ledger_facts(&self, ids: &BTreeSet<u64>) -> Result<LedgerFacts, String> {
        let mut facts = LedgerFacts::default();
        for entry in &self.kept().ledger {
            if entry.id.is_some_and(|id| ids.contains(&id)) {
                facts.record(entry);
            }
        }
        Ok(facts)
    }
    fn load_next_id(&self) -> Result<u64, String> {
        let kept = self.kept();
        let after_ledger = || kept.ledger.iter().filter_map(|e| e.id).max();
        Ok(kept
            .next_id
            .unwrap_or_else(|| after_ledger().map_or(1, |n| n + 1)))
    }
    fn save_next_id(&self, next_id: u64) -> Result<(), String> {
        self.kept().next_id = Some(next_id);
        Ok(())
    }
    fn load_devices(&self) -> Result<Vec<Device>, String> {
        Ok(self.kept().devices.clone())
    }
    fn save_devices(&self, devices: &[Device]) -> Result<(), String> {
        self.kept().devices = devices.to_vec();
        Ok(())
    }
    fn load_trusted(&self) -> Result<Vec<TrustRecord>, String> {
        Ok(self.kept().trusted.clone())
    }
    fn save_trusted(&self, records: &[TrustRecord]) -> Result<(), String> {
        self.kept().trusted = records.to_vec();
        Ok(())
    }
    fn update_trusted(
        &self,
        f: &mut dyn FnMut(&mut Vec<TrustRecord>) -> Result<(), String>,
    ) -> Result<(), String> {
        let mut kept = self.kept();
        let mut next = kept.trusted.clone();
        f(&mut next)?;
        kept.trusted = next;
        Ok(())
    }
    fn save_blob(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        let name = blob_name(name)?.to_owned();
        self.kept().blobs.insert(name, bytes.to_vec());
        Ok(())
    }
    fn load_blob(&self, name: &str) -> Result<Option<Vec<u8>>, String> {
        Ok(self.kept().blobs.get(blob_name(name)?).cloned())
    }
    fn remove_blob(&self, name: &str) -> Result<(), String> {
        self.kept().blobs.remove(blob_name(name)?);
        Ok(())
    }
    fn blob_names(&self) -> Result<Vec<String>, String> {
        Ok(self.kept().blobs.keys().cloned().collect())
    }
    fn load_enroll_code(&self) -> Result<Option<EnrollCode>, String> {
        Ok(self.kept().code.clone())
    }
    fn save_enroll_code(&self, code: &EnrollCode) -> Result<(), String> {
        self.kept().code = Some(code.clone());
        Ok(())
    }
    fn clear_enroll_code(&self) -> Result<(), String> {
        self.kept().code = None;
        Ok(())
    }
    fn load_or_create_seal_key(&self) -> Result<[u8; 32], String> {
        Ok(*self.kept().seal_key.get_or_insert([9; 32]))
    }
    fn replace_seal_key(&self) -> Result<[u8; 32], String> {
        let mut kept = self.kept();
        let key = kept
            .seal_key
            .map_or([10; 32], |k| k.map(|b| b.wrapping_add(1)));
        kept.seal_key = Some(key);
        Ok(key)
    }
    fn queue_announcement(&self, change: Announcement) -> Result<(), String> {
        let mut kept = self.kept();
        kept.queued += 1;
        let id = kept.queued;
        kept.announcements.push(Queued { id, change });
        Ok(())
    }
    fn load_announcements(&self) -> Result<Vec<Queued>, String> {
        Ok(self.kept().announcements.clone())
    }
    fn drop_announcements(&self, ids: &[u64]) -> Result<(), String> {
        self.kept().announcements.retain(|q| !ids.contains(&q.id));
        Ok(())
    }
    fn atomic(&self, f: &mut dyn FnMut() -> Result<(), String>) -> Result<(), String> {
        f()
    }
}

#[test]
fn the_suite_passes_on_files() {
    storage_suite::run(|| {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = common::scratch(&format!("storage-files-{n}"));
        Box::new(FileStorage::new(&dir))
    });
}

#[test]
fn the_suite_passes_in_memory() {
    storage_suite::run(|| Box::<Memory>::default());
}

/// A host whose wall clock stands where the fixtures were written, so that
/// their request and window are still open, and whose log is kept.
struct Then(Arc<Mutex<Vec<String>>>);

impl Host for Then {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_798_656_077)
    }
    fn monotonic(&self) -> Instant {
        Instant::now()
    }
    fn log(&self, line: &str) {
        self.0.lock().unwrap().push(line.to_owned());
    }
    fn deliver(&self, _: Vec<PushRequest>) {}
}

#[test]
fn files_written_by_the_last_release_load() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/state-f5b2a08");
    let dir = common::scratch("storage-last-release");
    for file in [
        "devices.json",
        "enroll-code.json",
        "ledger.jsonl",
        "next_id",
        "state.json",
        "trusted.json",
    ] {
        std::fs::copy(fixtures.join(file), dir.join(file)).unwrap();
    }

    let files = FileStorage::new(&dir);
    assert_eq!(files.load_devices().unwrap()[0].name, "phone");
    assert_eq!(files.load_next_id().unwrap(), 4);
    assert_eq!(files.load_trusted().unwrap()[0].project, "net");
    assert_eq!(files.read_ledger(None, 50).unwrap().len(), 5);
    let code = files.load_enroll_code().unwrap().unwrap();
    assert_eq!((code.device_name.as_str(), code.failures), ("tablet", 1));
    assert!(files.load_state().unwrap().is_some());

    let ca_key = dir.join("user_ca");
    UserCa::generate("test CA")
        .unwrap()
        .write_openssh_file(&ca_key)
        .unwrap();
    let mut config = common::test_config(&dir, &ca_key, None, &[], &[]);
    config
        .principals
        .insert("web02".into(), "agent-admin:web02".into());
    let secrets = Secrets {
        ca_key: std::fs::read_to_string(&ca_key).unwrap(),
        apns_key: None,
    };
    let log = Arc::new(Mutex::new(Vec::new()));
    let daemon = Daemon::new(
        config,
        secrets,
        Box::new(files.clone()),
        Arc::new(Then(log.clone())),
    )
    .unwrap();
    assert_eq!(
        *log.lock().unwrap(),
        ["shoephoned: restored 1 open window(s) from saved state"]
    );
    assert_eq!(files.load_trusted().unwrap().len(), 1, "still trusted");

    let runtime = tokio::runtime::Runtime::new().unwrap();
    let listener = runtime
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = Arc::new(daemon).router();
    runtime.spawn(async move { axum::serve(listener, app).await.unwrap() });
    let status = get(&base, "/api/status");
    assert_eq!(status["devices"], serde_json::json!(["phone"]));
    assert_eq!(status["windows"][0]["host"], "web01", "{status}");
    let pending = get(&base, "/api/pending");
    assert_eq!(pending["pending"]["id"], 3, "{pending}");
    assert_eq!(pending["pending"]["host"], "web02", "{pending}");
}

/// The system's clocks, what was pushed and what was logged.
#[derive(Default)]
struct Recording(Mutex<Vec<String>>, Mutex<Vec<String>>);

impl Host for Recording {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }

    fn monotonic(&self) -> Instant {
        Instant::now()
    }

    fn log(&self, line: &str) {
        self.1.lock().unwrap().push(line.to_owned());
    }

    fn deliver(&self, batch: Vec<PushRequest>) {
        let bodies = batch
            .into_iter()
            .map(|p| String::from_utf8_lossy(&p.body).into_owned());
        self.0.lock().unwrap().extend(bodies);
    }
}

/// What a daemon that starts again finds of the device changes: who is
/// enrolled, the ledger's lines about devices, and the alerts that have been
/// sent or still wait.
struct Found {
    devices: usize,
    ledger: Vec<String>,
    added: bool,
    removed: bool,
}

fn found(dir: &Path, sent: &[String]) -> Found {
    let storage = FileStorage::new(dir);
    let waiting = storage.load_announcements().unwrap_or_default();
    let alerted = |change, text: &str| {
        waiting.iter().any(|q| q.change == change) || sent.iter().any(|s| s.contains(text))
    };
    Found {
        devices: storage.load_devices().unwrap().len(),
        ledger: storage
            .read_ledger(None, 100)
            .unwrap_or_default()
            .into_iter()
            .map(|l| l.kind)
            .collect(),
        added: alerted(Announcement::DeviceAdded, "was added"),
        removed: alerted(Announcement::DeviceRemoved, "was removed"),
    }
}

/// Enroll one device with a daemon whose writes fail as `break_it` says.
fn enroll_with(name: &str, break_it: impl FnOnce(&Failing)) -> (u16, Found) {
    let dir = common::scratch(&format!("storage-enroll-{name}"));
    let ca_key = dir.join("user_ca");
    UserCa::generate("test CA")
        .unwrap()
        .write_openssh_file(&ca_key)
        .unwrap();
    let mut config = common::test_config(&dir, &ca_key, None, &[], &[]);
    let url = "http://127.0.0.1:9/topic".to_owned();
    config.notify = Some(shoephone::notify::NotifyConfig {
        url,
        token: None,
        click: None,
    });
    let secrets = Secrets {
        ca_key: std::fs::read_to_string(&ca_key).unwrap(),
        apns_key: None,
    };
    let failing = Failing::default();
    let storage = Box::new(Faulty {
        inner: Box::new(FileStorage::new(&dir)),
        failing: failing.clone(),
    });
    let host = Arc::new(Recording::default());
    let daemon = Arc::new(Daemon::new(config, secrets, storage, host.clone()).unwrap());
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let listener = runtime
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = daemon.router();
    runtime.spawn(async move { axum::serve(listener, app).await.unwrap() });

    FileStorage::new(&dir)
        .save_enroll_code(&EnrollCode {
            sha256: sha256_hex("TESTCODE"),
            device_name: "phone".into(),
            expires_at: shoephone::store::unix(SystemTime::now()) + 600,
            failures: 0,
        })
        .unwrap();
    let code = serde_json::json!({ "code": "TESTCODE" });
    let (http, ccr) = post(&base, "/api/enroll/start", code);
    assert_eq!(http, 200, "{ccr}");
    let key = common::softkey::SoftKey::new("localhost", "http://localhost");
    let challenge = ccr["publicKey"]["challenge"].as_str().unwrap();
    let body =
        serde_json::json!({ "code": "TESTCODE", "credential": key.register(challenge, 0x45) });
    break_it(&failing);
    let (http, _) = post(&base, "/api/enroll/finish", body);
    let sent = host.0.lock().unwrap().clone();
    (http, found(&dir, &sent))
}

const ENROLL_STEPS: [&str; 4] = [
    "queue_announcement",
    "append_ledger",
    "save_devices",
    "clear_enroll_code",
];

#[test]
fn a_stop_at_any_step_of_an_enrollment_hides_no_device() {
    for step in ENROLL_STEPS.into_iter().chain(["drop_announcements"]) {
        let (_, found) = enroll_with(&format!("stop-{step}"), |f| f.stop_at(step));
        if found.devices > 0 {
            assert_eq!(found.ledger, ["device_added"], "{step}");
            assert!(found.added, "{step}");
        }
    }
}

#[test]
fn a_failed_step_of_an_enrollment_enrolls_nobody_and_the_record_ends_true() {
    for step in ENROLL_STEPS {
        let (http, found) = enroll_with(&format!("fail-{step}"), |f| f.fail_next(step));
        assert!(http >= 500, "{step}: {http}");
        assert_eq!(found.devices, 0, "{step}");
        match step {
            "queue_announcement" | "append_ledger" => assert!(found.ledger.is_empty(), "{step}"),
            _ => {
                assert_eq!(found.ledger, ["device_added", "device_removed"], "{step}");
                assert!(found.added && found.removed, "{step}");
            }
        }
    }
    let (http, found) = enroll_with("fail-nothing", |_| {});
    assert_eq!((http, found.devices), (200, 1));
    assert_eq!(found.ledger, ["device_added"]);
    assert!(found.added && !found.removed);
}

/// Forget the one enrolled device over storage whose writes fail as
/// `break_it` says.
fn forget_with(name: &str, break_it: impl FnOnce(&Failing)) -> (Result<(), String>, Found) {
    let dir = common::scratch(&format!("storage-forget-{name}"));
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/state-f5b2a08");
    std::fs::copy(fixtures.join("devices.json"), dir.join("devices.json")).unwrap();
    let devices = FileStorage::new(&dir).load_devices().unwrap();
    let handle = devices[0].handle();
    FileStorage::new(&dir).save_devices(&devices[..1]).unwrap();
    let failing = Failing::default();
    break_it(&failing);
    let storage = Faulty {
        inner: Box::new(FileStorage::new(&dir)),
        failing,
    };
    let done = shoephone::store::forget_device(&storage, &handle, SystemTime::now());
    (done.map(drop), found(&dir, &[]))
}

#[test]
fn a_stop_or_a_failure_at_any_step_of_a_removal() {
    for step in ["queue_announcement", "save_devices", "append_ledger"] {
        let (done, found) = forget_with(&format!("stop-{step}"), |f| f.stop_at(step));
        assert!(done.is_err(), "{step}");
        // Gone only if the others will be told. A stop between the save and
        // the line leaves a removal that is announced and not in the ledger.
        if found.devices == 0 {
            assert!(found.removed || step == "queue_announcement", "{step}");
        }
        assert!(found.ledger.is_empty(), "{step}");

        let (done, found) = forget_with(&format!("fail-{step}"), |f| f.fail_next(step));
        assert!(done.is_err(), "{step}");
        // A queue or a ledger that cannot be written stops no removal.
        assert_eq!(found.devices, usize::from(step == "save_devices"), "{step}");
    }
    let (done, found) = forget_with("fail-nothing", |_| {});
    assert!(done.is_ok());
    assert_eq!(found.devices, 0);
    assert_eq!(found.ledger, ["device_removed"]);
    assert!(found.removed);
}

#[test]
fn an_enrollment_that_cannot_be_taken_back_stays_recorded() {
    let (http, found) = enroll_with("landed", |f| f.fail_next("save_devices_landed"));
    assert!(http >= 500, "{http}");
    assert_eq!(found.devices, 1);
    assert_eq!(found.ledger, ["device_added"]);
    assert!(found.added && !found.removed);
}

/// A queue file in `dir` that cannot be parsed, and its bytes.
fn unparsable_queue(dir: &Path) -> &'static [u8] {
    let bytes = b"[{\"id\": 1, \"cha";
    std::fs::write(dir.join("announcements.json"), bytes).unwrap();
    bytes
}

#[test]
fn only_queuing_replaces_a_queue_that_cannot_be_parsed() {
    let dir = common::scratch("storage-queue-parse");
    let storage = FileStorage::new(&dir);
    let bytes = unparsable_queue(&dir);
    assert!(storage.load_announcements().is_err());
    assert!(storage.drop_announcements(&[1]).is_err());
    assert_eq!(
        std::fs::read(dir.join("announcements.json")).unwrap(),
        bytes
    );
    storage
        .queue_announcement(Announcement::DeviceRemoved)
        .unwrap();
    assert_eq!(storage.load_announcements().unwrap().len(), 1);
}

#[test]
fn a_queue_that_cannot_be_read_is_left_alone() {
    use std::os::unix::fs::PermissionsExt;
    let dir = common::scratch("storage-queue-read");
    let storage = FileStorage::new(&dir);
    storage
        .queue_announcement(Announcement::DeviceAdded)
        .unwrap();
    let path = dir.join("announcements.json");
    let mode = |mode| {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    mode(0o000);
    if std::fs::read(&path).is_ok() {
        return; // Root reads it whatever it says.
    }
    assert!(
        storage
            .queue_announcement(Announcement::DeviceRemoved)
            .is_err()
    );
    assert!(storage.drop_announcements(&[]).is_err());
    mode(0o600);
    let waiting = storage.load_announcements().unwrap();
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].change, Announcement::DeviceAdded);
}

/// A daemon over `storage` that records its log and pushes.
fn recording_daemon(dir: &Path, storage: Box<dyn Storage>) -> (Daemon, Arc<Recording>) {
    let ca_key = dir.join("user_ca");
    UserCa::generate("test CA")
        .unwrap()
        .write_openssh_file(&ca_key)
        .unwrap();
    let mut config = common::test_config(dir, &ca_key, None, &[], &[]);
    config.notify = Some(shoephone::notify::NotifyConfig {
        url: "http://127.0.0.1:9/topic".to_owned(),
        token: None,
        click: None,
    });
    let secrets = Secrets {
        ca_key: std::fs::read_to_string(&ca_key).unwrap(),
        apns_key: None,
    };
    let host = Arc::new(Recording::default());
    let daemon = Daemon::new(config, secrets, storage, host.clone()).unwrap();
    (daemon, host)
}

#[test]
fn an_unparsable_queue_is_logged_once() {
    let dir = common::scratch("storage-queue-log");
    let (daemon, host) = recording_daemon(&dir, Box::new(FileStorage::new(&dir)));
    let bytes = unparsable_queue(&dir);
    for _ in 0..3 {
        daemon.reap_expired();
    }
    let logged = host.1.lock().unwrap();
    let about = logged
        .iter()
        .filter(|l| l.contains("announcements"))
        .count();
    assert_eq!(about, 1, "{logged:?}");
    assert_eq!(
        std::fs::read(dir.join("announcements.json")).unwrap(),
        bytes
    );
}

#[test]
fn an_alert_the_queue_will_not_drop_is_sent_once() {
    let dir = common::scratch("storage-queue-drop");
    let failing = Failing::default();
    let storage = Box::new(Faulty {
        inner: Box::new(FileStorage::new(&dir)),
        failing: failing.clone(),
    });
    let (daemon, host) = recording_daemon(&dir, storage);
    FileStorage::new(&dir)
        .queue_announcement(Announcement::DeviceRemoved)
        .unwrap();
    failing.fail_next("drop_announcements");
    daemon.reap_expired();
    daemon.reap_expired();
    assert_eq!(host.0.lock().unwrap().len(), 1);
    // And the second tick dropped it.
    let waiting = FileStorage::new(&dir).load_announcements().unwrap();
    assert!(waiting.is_empty());
}

#[test]
fn a_queue_that_cannot_be_read_stops_an_enrollment_and_not_a_removal() {
    let (http, found) = enroll_with("queue-unread", |f| f.fail_next("queue_announcement"));
    assert!(http >= 500, "{http}");
    assert_eq!((found.devices, found.ledger.len()), (0, 0));
    let (done, found) = forget_with("queue-unread", |f| f.fail_next("queue_announcement"));
    assert!(done.is_err(), "reported");
    assert_eq!(found.devices, 0);
}

#[test]
fn the_queue_goes_on_where_there_is_no_lock_to_take() {
    let dir = common::scratch("storage-queue-unlocked");
    // A lock file that cannot be opened, as where there is no lock.
    std::fs::create_dir(dir.join("announcements.lock")).unwrap();
    let storage = FileStorage::new(&dir);
    storage
        .queue_announcement(Announcement::DeviceAdded)
        .unwrap();
    let id = storage.load_announcements().unwrap()[0].id;
    storage.drop_announcements(&[id]).unwrap();
    assert!(storage.load_announcements().unwrap().is_empty());
}

#[test]
fn a_device_list_not_saved_for_sure_is_reported_as_uncertain() {
    use std::os::unix::fs::PermissionsExt;
    let dir = common::scratch("storage-forget-unsynced");
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/state-f5b2a08");
    std::fs::copy(fixtures.join("devices.json"), dir.join("devices.json")).unwrap();
    let storage = FileStorage::new(&dir);
    let devices = storage.load_devices().unwrap();
    // Written and renamed into, but the directory cannot be opened to sync it.
    let mode = |mode| {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    mode(0o300);
    if std::fs::File::open(&dir).is_ok() {
        mode(0o700);
        return; // Root opens it whatever it says.
    }
    let done = shoephone::store::forget_device(&storage, &devices[0].handle(), SystemTime::now());
    mode(0o700);
    let why = done.unwrap_err();
    assert!(why.contains("uncertain"), "{why}");
    assert!(why.contains("run forget again"), "{why}");
    assert_eq!(storage.load_devices().unwrap().len(), devices.len() - 1);
}

#[test]
fn a_start_removes_what_unfinished_key_and_queue_writes_left() {
    let dir = common::scratch("storage-leftovers");
    let storage = FileStorage::new(&dir);
    storage.remove_temp_files().unwrap();
    assert!(!dir.join("announcements.lock").exists());
    let leftovers = [
        "seal.key.123",
        "seal.key.tmp.123",
        "seal.tmp.123",
        "announcements.tmp.123",
    ];
    let kept = ["seal.key", "announcements.json", "seal.key.old", "notes"];
    for name in leftovers.iter().chain(&kept) {
        std::fs::write(dir.join(name), "x").unwrap();
    }
    let _lock = storage.lock().unwrap();
    storage.remove_temp_files().unwrap();
    for name in leftovers {
        assert!(!dir.join(name).exists(), "{name}");
    }
    for name in kept {
        assert!(dir.join(name).exists(), "{name}");
    }
}

/// Delivers only when told to, and says when it was asked.
struct Held {
    asked: Mutex<std::sync::mpsc::Sender<()>>,
    release: Mutex<std::sync::mpsc::Receiver<()>>,
    sent: Mutex<usize>,
}

impl Host for Held {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }

    fn monotonic(&self) -> Instant {
        Instant::now()
    }

    fn log(&self, _line: &str) {}

    fn deliver(&self, batch: Vec<PushRequest>) {
        if batch.is_empty() {
            return;
        }
        self.asked.lock().unwrap().send(()).unwrap();
        self.release.lock().unwrap().recv().unwrap();
        *self.sent.lock().unwrap() += batch.len();
    }
}

#[test]
fn an_alert_stays_queued_until_the_sender_has_it() {
    let dir = common::scratch("storage-queue-overlap");
    let (ca_key, mut config) = {
        let ca_key = dir.join("user_ca");
        UserCa::generate("test CA")
            .unwrap()
            .write_openssh_file(&ca_key)
            .unwrap();
        let config = common::test_config(&dir, &ca_key, None, &[], &[]);
        (ca_key, config)
    };
    config.notify = Some(shoephone::notify::NotifyConfig {
        url: "http://127.0.0.1:9/topic".to_owned(),
        token: None,
        click: None,
    });
    let secrets = Secrets {
        ca_key: std::fs::read_to_string(&ca_key).unwrap(),
        apns_key: None,
    };
    let (asked, was_asked) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel();
    let host = Arc::new(Held {
        asked: Mutex::new(asked),
        release: Mutex::new(released),
        sent: Mutex::new(0),
    });
    let storage = Box::new(FileStorage::new(&dir));
    let daemon = Daemon::new(config, secrets, storage, host.clone()).unwrap();
    FileStorage::new(&dir)
        .queue_announcement(Announcement::DeviceRemoved)
        .unwrap();
    let wait = std::time::Duration::from_millis(300);
    std::thread::scope(|runs| {
        runs.spawn(|| daemon.reap_expired());
        was_asked.recv().unwrap();
        let second = runs.spawn(|| daemon.reap_expired());
        std::thread::sleep(wait);
        let waiting = FileStorage::new(&dir).load_announcements().unwrap();
        let second_done = second.is_finished();
        // Let both runs end before anything here can fail.
        release.send(()).unwrap();
        assert_eq!(waiting.len(), 1);
        assert!(!second_done, "the second run did not wait");
    });
    assert_eq!(*host.sent.lock().unwrap(), 1);
    let waiting = FileStorage::new(&dir).load_announcements().unwrap();
    assert!(waiting.is_empty());
}
